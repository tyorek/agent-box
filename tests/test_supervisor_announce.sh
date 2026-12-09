#!/bin/bash
# supervisor kuma_push() with a pending approval (agent-box-platform 0018): announced once on the governance webhook
# with Kuma up; with no webhook (or a failed post) Kuma goes down as before.
. "$(dirname "$0")/lib.sh"
start_kuma
python3 - "$T/discord.log" >/dev/null 2>&1 <<'PY' &
import http.server, sys, socketserver
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        log.write(body.replace("\n", " ") + "\n"); self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); open(sys.argv[1] + ".port", "w").write(str(s.server_address[1])); s.serve_forever()
PY
DPID=$!; trap 'kill $DPID $KUMA_PID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/discord.log.port" ] && break; sleep 0.1; done
D="http://127.0.0.1:$(cat "$T/discord.log.port")/hook"
mkdir -p "$T/home/agents/supervisor/approvals" "$T/home/agents/supervisor/logs"; cp "$AGENTS_DIR/agents.json" "$T/home/agents/"
echo "{\"id\": \"ap1\", \"action\": \"write\", \"path\": \"/x/y\", \"status\": \"pending\", \"created\": $(date +%s)}" > "$T/home/agents/supervisor/approvals/ap1.json"
push() {   # $1 = webhook url or empty; $2 = number of pushes in the one process
  (cd "$AGENTS_DIR/supervisor" && SUPERVISOR_HOME="$T/home" SUPERVISOR_DIR="$T/home/agents/supervisor" \
    KUMA_PUSH_SUPERVISOR_APPROVALS="$KUMA_URL" DISCORD_WEBHOOK_CS_GOVERNANCE="$1" timeout 30 python3 -c "
import sys; sys.argv=['server.py']
src=open('server.py').read(); cut=src.index('def kuma_loop')
g={'__file__':'server.py','__name__':'chk'}; exec(compile(src[:cut],'server.py','exec'),g)
for _ in range($2): g['kuma_push']()" >/dev/null 2>&1)
}
echo "KUMA_PUSH_SUPERVISOR_APPROVALS=$KUMA_URL" > "$AGENT_ENV"
: > "$T/kuma.log"; push "" 1
expect "no webhook: Kuma goes down with the approval" "grep -q 'status=down msg=1 approval' '$T/kuma.log'"
echo "DISCORD_WEBHOOK_CS_GOVERNANCE=$D" >> "$AGENT_ENV"
: > "$T/kuma.log"; push "$D" 2
expect "webhook set: the approval is posted once, not every minute" "[ \$(grep -c . '$T/discord.log') = 1 ]"
expect "the post names the approval" "grep -q 'approval(s) waiting' '$T/discord.log'"
expect "both pushes keep Kuma up" "[ \$(grep -c 'status=up msg=1 approval' '$T/kuma.log') = 2 ]"
