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
cat > "$T/stubs/claude" <<SH
#!/bin/bash
cat >/dev/null
case "\$(cat '$T/claude-mode')" in
  limit) echo '{"type":"result","is_error":true,"duration_api_ms":0,"result":"Claude AI usage limit reached. Your limit resets at 2pm."}'; exit 1;;
  auth)  echo '{"type":"result","is_error":true,"result":"Failed to authenticate. API Error: 401 Invalid bearer token"}'; exit 1;;
  *)     echo '{"type":"result","result":"{\"verdict\":\"pass\",\"corrections\":[]}"}';;
esac
SH
cat > "$T/stubs/rsync" <<SH
#!/bin/bash
echo "\$@" >> '$T/rsync.log'
SH
chmod +x "$T/stubs/claude" "$T/stubs/rsync"
printf 'KUMA_PUSH_OSINT_DIGEST=%s\nDIGEST_PUSH_TARGET=viewer@test\n' "$KUMA_URL" > "$AGENT_ENV"
runs() { wc -l < "$D/osint-runs" 2>/dev/null || echo 0; }

echo limit > "$T/claude-mode"; "$D/run.sh" >/dev/null 2>&1; rc=$?
expect "usage limit: run holds the digest (exit 2)" "[ $rc -eq 2 ] && [ -s '$D/reports/.held/$TODAY.md' ] && [ ! -e '$D/reports/$TODAY.md' ]"
expect "usage limit: audit log records kind usage-limit with the real message" "tail -1 '$AGENTS_DIR/osint-audit/audit-log.jsonl' | grep -q '\"kind\": \"usage-limit\".*limit resets at 2pm'"
expect "usage limit: full claude output kept in last-error.txt" "grep -q 'usage limit reached' '$AGENTS_DIR/osint-audit/last-error.txt'"
expect "usage limit: Kuma down names the kind" "tail -1 '$T/kuma.log' | grep -q 'status=down msg=held for audit (usage-limit)'"
expect "usage limit: nothing published" "[ ! -e '$T/rsync.log' ]"

"$D/run.sh" >/dev/null 2>&1; rc=$?
expect "still limited: held again, local model not rerun" "[ $rc -eq 2 ] && [ \$(runs) -eq 1 ] && [ -s '$D/reports/.held/$TODAY.md' ]"

echo ok > "$T/claude-mode"; "$D/run.sh" >/dev/null 2>&1; rc=$?
expect "limit cleared: held report re-audited and back in reports/" "[ $rc -eq 0 ] && [ -s '$D/reports/$TODAY.md' ] && [ ! -e '$D/reports/.held/$TODAY.md' ]"
expect "limit cleared: local model not rerun" "[ \$(runs) -eq 1 ]"
expect "limit cleared: today's report published as news.md" "grep -q 'reports/$TODAY.md viewer@test:news.md' '$T/rsync.log'"
expect "limit cleared: Kuma up" "tail -1 '$T/kuma.log' | grep -q '^status=up'"

n=$(wc -l < "$T/rsync.log"); "$D/run.sh" >/dev/null 2>&1; rc=$?
expect "report already published: exit 0, no model run, no republish" "[ $rc -eq 0 ] && [ \$(runs) -eq 1 ] && [ \$(wc -l < '$T/rsync.log') -eq $n ]"

rm -f "$D/reports/$TODAY.md"; echo auth > "$T/claude-mode"; "$D/run.sh" >/dev/null 2>&1
expect "401 is recorded as kind auth" "tail -1 '$AGENTS_DIR/osint-audit/audit-log.jsonl' | grep -q '\"kind\": \"auth\"'"

old=$(date -d '-5 days' +%F); mkdir -p "$D/reports/.held"; cp "$D/reports/.held/$TODAY.md" "$D/reports/.held/$old.md"; cp "$D/reports/.raw/$TODAY.json" "$D/reports/.raw/$old.json"
echo ok > "$T/claude-mode"; "$D/run.sh" >/dev/null 2>&1
expect "held reports older than 3 days are left alone" "[ -e '$D/reports/.held/$old.md' ] && [ -s '$D/reports/$TODAY.md' ]"

expect "supervisor may start osint-digest" "python3 '$AGENTS_DIR/bin/agents' runnable | grep -qx osint-digest"
