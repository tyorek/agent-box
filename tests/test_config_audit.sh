#!/bin/bash
# hcms-*-audit: GET only, unchanged differences skip the model, external backups never see changed
# lines, and the backup is always Grok.
. "$(dirname "$0")/lib.sh"
python3 - "$T" >/dev/null 2>&1 <<'PY' &
import http.server, json, os, socketserver, sys
T = sys.argv[1]
def log(name, line): open(os.path.join(T, name), "a").write(line + "\n")
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, code, obj):
        self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(obj).encode())
    def do_GET(self):
        log("hcms.log", "GET " + self.path + " " + self.headers.get("Authorization", ""))
        if self.path == "/api/baselines/pending":
            return self.reply(200, [{"device_name": "bunode1", "device_type": "unbound", "candidate_backup_id": "b1",
                                     "candidate_version": 5, "baseline_version": 4},
                                    {"device_name": "dc01", "device_type": "ad_dc", "candidate_backup_id": "d1"}])
        h = "h2" if os.path.exists(os.path.join(T, "changed")) else "h1"
        self.reply(200, {"verdict": "needs_admin", "reason": "contains security changes", "triage_hash": h,
                         "counts": {"security": 1}, "files": [{"path": "etc/unbound.conf", "change": "changed",
                         "category": "security", "examples": {"security": ["SECRETLINE access-control"]}}]})
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/xai/chat/completions":
            log("grok.log", body.replace("\n", " "))
            return self.reply(200, {"choices": [{"message": {"content": "bunode1 needs you (grok)"}}]})
        if self.path == "/llm/v1/chat/completions":
            log("local.log", body.replace("\n", " "))
            if os.path.exists(os.path.join(T, "localdown")):
                return self.reply(200, {"choices": [{"message": {"content": ""}, "finish_reason": "length"}]})
            return self.reply(200, {"choices": [{"message": {"content": "bunode1 needs you"}, "finish_reason": "stop"}]})
        log("hcms.log", "POST " + self.path); self.reply(403, {})
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H)
open(os.path.join(T, "port"), "w").write(str(s.server_address[1])); s.serve_forever()
PY
KUMA_PID=$!; for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
U="http://127.0.0.1:$(cat "$T/port")"
printf 'HCMS_AGENT_TOKEN=tok\nHCMS_URL=%s\nLOCAL_LLM_URL=%s/llm\nXAI_API_KEY=k\nXAI_URL=%s/xai\n' "$U" "$U" "$U" > "$AGENT_ENV"
A="$AGENTS_DIR/hcms-dns-audit"
run() { rm -f "$A"/reports/*.md; bash "$A/run.sh" > "$T/run.out" 2>&1; }
run; rc=$?
expect "dns audit runs" "[ $rc -eq 0 ]"
expect "report carries HCMS's own verdict" "grep -q 'bunode1 v5 vs baseline v4: needs_admin' '$A'/reports/*.md"
expect "only its own group is reported" "! grep -q dc01 '$A'/reports/*.md"
expect "the local model gets the changed lines" "grep -q SECRETLINE '$T/local.log'"
expect "a flagged report stays local" "[ ! -e '$T/grok.log' ]"
run
expect "an unchanged difference skips the model" "grep -q 'nothing new' '$T/run.out' && [ \$(wc -l < '$T/local.log') -eq 1 ]"
touch "$T/localdown"; rm "$A/state/reported.json"
run
expect "first local failure goes to Grok" "grep -q 'Written by Grok' '$A'/reports/*.md"
rm "$A/state/reported.json"; run
expect "second local failure goes to Grok again" "grep -q 'Written by Grok' '$A'/reports/*.md"
expect "Grok never sees changed lines" "grep -q etc/unbound.conf '$T/grok.log' && ! grep -q SECRETLINE '$T/grok.log'"
sed -i '/^XAI_API_KEY/d' "$AGENT_ENV"; rm "$A/state/reported.json"; run
expect "without a Grok key the backup fails closed when the Grok CLI stub fails too" "! grep -qs 'Written by' '$A'/reports/*.md && grep -qi 'grok' '$T/run.out' '$A'/logs/*.log"
expect "HCMS only ever gets GET requests" "! grep -q '^POST' '$T/hcms.log'"
