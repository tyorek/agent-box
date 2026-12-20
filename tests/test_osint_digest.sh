#!/bin/bash
# osint-digest/run.sh + osint-audit/audit.py: held audits are retried, today's digest is written once.
. "$(dirname "$0")/lib.sh"
start_kuma
D="$AGENTS_DIR/osint-digest"; TODAY=$(date +%F)
cat > "$D/osint.py" <<'PY'
import datetime, json, os
d = datetime.date.today().isoformat()
open("osint-runs", "a").write("x\n")
os.makedirs("reports/.raw", exist_ok=True)
open(f"reports/{d}.md", "w").write("# OSINT digest\n\n### Headline one\n- A claim — [Outlet](http://x)\n")
json.dump([{"headline": "Headline one", "ids": {"A1": {"outlet": "Outlet", "link": "http://x"}},
            "claims": [{"claim": "A claim", "tier": "unverified", "sources": ["A1"]}]}],
          open(f"reports/.raw/{d}.json", "w"))
PY
cat > "$T/stubs/grok" <<SH
#!/bin/bash
echo "\$*" >> '$T/grok-args.log'
pf=""; prev=""
for a in "\$@"; do [ "\$prev" = "--prompt-file" ] && pf="\$a"; prev="\$a"; done
[ -n "\$pf" ] && cat "\$pf" >> '$T/grok-prompt.log'
case "\$(cat '$T/grok-mode')" in
  limit) echo "Grok usage limit reached. Your limit resets at 2pm." >&2; exit 1;;
  auth)  echo "Failed to authenticate. 401 Invalid bearer token. Run grok login." >&2; exit 1;;
  *)     echo '{"verdict":"pass","corrections":[]}';;
esac
SH
cat > "$T/stubs/rsync" <<SH
#!/bin/bash
echo "\$@" >> '$T/rsync.log'
SH
chmod +x "$T/stubs/grok" "$T/stubs/rsync"
printf 'KUMA_PUSH_OSINT_DIGEST=%s\nDIGEST_PUSH_TARGET=viewer@test\n' "$KUMA_URL" > "$AGENT_ENV"
runs() { wc -l < "$D/osint-runs" 2>/dev/null || echo 0; }

echo limit > "$T/grok-mode"; "$D/run.sh" >/dev/null 2>&1; rc=$?
expect "usage limit: run holds the digest (exit 2)" "[ $rc -eq 2 ] && [ -s '$D/reports/.held/$TODAY.md' ] && [ ! -e '$D/reports/$TODAY.md' ]"
expect "usage limit: audit log records kind usage-limit with the real message" "tail -1 '$AGENTS_DIR/osint-audit/audit-log.jsonl' | grep -q '\"kind\": \"usage-limit\".*limit resets at 2pm'"
expect "usage limit: full grok output kept in last-error.txt" "grep -q 'usage limit reached' '$AGENTS_DIR/osint-audit/last-error.txt'"
expect "usage limit: Kuma down names the kind" "tail -1 '$T/kuma.log' | grep -q 'status=down msg=held for audit (usage-limit)'"
expect "usage limit: nothing published" "[ ! -e '$T/rsync.log' ]"

"$D/run.sh" >/dev/null 2>&1; rc=$?
expect "still limited: held again, local model not rerun" "[ $rc -eq 2 ] && [ \$(runs) -eq 1 ] && [ -s '$D/reports/.held/$TODAY.md' ]"

echo ok > "$T/grok-mode"; "$D/run.sh" >/dev/null 2>&1; rc=$?
expect "limit cleared: held report re-audited and back in reports/" "[ $rc -eq 0 ] && [ -s '$D/reports/$TODAY.md' ] && [ ! -e '$D/reports/.held/$TODAY.md' ]"
expect "limit cleared: local model not rerun" "[ \$(runs) -eq 1 ]"
expect "limit cleared: today's report published as news.md" "grep -q 'reports/$TODAY.md viewer@test:news.md' '$T/rsync.log'"
expect "limit cleared: Kuma up" "tail -1 '$T/kuma.log' | grep -q '^status=up'"

n=$(wc -l < "$T/rsync.log"); "$D/run.sh" >/dev/null 2>&1; rc=$?
expect "report already published: exit 0, no model run, no republish" "[ $rc -eq 0 ] && [ \$(runs) -eq 1 ] && [ \$(wc -l < '$T/rsync.log') -eq $n ]"

rm -f "$D/reports/$TODAY.md"; echo auth > "$T/grok-mode"; "$D/run.sh" >/dev/null 2>&1
expect "401 is recorded as kind auth" "tail -1 '$AGENTS_DIR/osint-audit/audit-log.jsonl' | grep -q '\"kind\": \"auth\"'"

old=$(date -d '-5 days' +%F); mkdir -p "$D/reports/.held"; cp "$D/reports/.held/$TODAY.md" "$D/reports/.held/$old.md"; cp "$D/reports/.raw/$TODAY.json" "$D/reports/.raw/$old.json"
echo ok > "$T/grok-mode"; "$D/run.sh" >/dev/null 2>&1
expect "held reports older than 3 days are left alone" "[ -e '$D/reports/.held/$old.md' ] && [ -s '$D/reports/$TODAY.md' ]"

expect "the Grok auditor gets the bundle from a prompt file" "grep -q '<stories>' '$T/grok-prompt.log'"
expect "the Grok auditor may fetch and search the web" "grep -q -- '--allow WebFetch' '$T/grok-args.log' && grep -q -- '--allow WebSearch' '$T/grok-args.log' && ! grep -q -- '--disable-web-search' '$T/grok-args.log'"
expect "the Grok auditor cannot run shell or change files" "grep -q -- '--deny Bash' '$T/grok-args.log' && grep -q -- '--deny Write' '$T/grok-args.log' && grep -q -- '--permission-mode dontAsk' '$T/grok-args.log'"
expect "a passed audit is labelled as Grok's" "grep -q 'Audited by Grok' '$D/reports/$TODAY.md'"
expect "supervisor may start osint-digest" "python3 '$AGENTS_DIR/bin/agents' runnable | grep -qx osint-digest"

# osint-digest 0008: a model that is not fully in VRAM stops the run with exit 3
cat > "$T/ps.py" <<'PY'
import http.server, json, sys, threading
mode = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        m = {"gpu": [{"name": "gemma", "size": 1000, "size_vram": 1000}], "cpu": [{"name": "gemma", "size": 1000, "size_vram": 300}], "none": []}[mode]
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"models": m}).encode())
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H); print(s.server_port, flush=True); s.serve_forever()
PY
for mode in gpu cpu none; do
    python3 "$T/ps.py" $mode > "$T/ps.$mode" & PIDS="${PIDS:-} $!"
done
sleep 1
chk() { LOCAL_LLM_URL="http://127.0.0.1:$(head -1 "$T/ps.$1")" python3 - "$ROOT/osint-digest" <<'PY'
import os, sys; sys.path.insert(0, sys.argv[1]); os.chdir(sys.argv[1])
import osint; osint.CFG["LOCAL_LLM_URL"] = os.environ["LOCAL_LLM_URL"]
try: osint.gpu_check("test"); print("ok")
except osint.OnCPU as e: print("cpu", e)
PY
}
expect "0008: model fully in VRAM passes" "[ \"\$(chk gpu)\" = ok ]"
expect "0008: model 30% in VRAM stops the run" "chk cpu | grep -q '^cpu gemma is 30% in VRAM'"
expect "0008: nothing loaded yet passes" "[ \"\$(chk none)\" = ok ]"
kill $PIDS 2>/dev/null
