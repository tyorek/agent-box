# tests/lib.sh -- helpers for the test_* scripts: a throwaway AGENTS_DIR, stubs, a fake Kuma.
ROOT="$1"
T="$(mktemp -d)"; trap 'kill $KUMA_PID 2>/dev/null; rm -rf "$T"' EXIT
export AGENTS_DIR="$T/agents" AGENT_ENV="$T/agent.env" TMPDIR="$T/tmp" SSH_KEY="$T/key"
mkdir -p "$AGENTS_DIR" "$TMPDIR" "$T/stubs"; : > "$AGENT_ENV"
cp -a "$ROOT/." "$AGENTS_DIR/"; rm -rf "$AGENTS_DIR/.git"
export PATH="$T/stubs:$PATH"
printf '#!/bin/bash\nexit 1\n' > "$T/stubs/grok"; chmod +x "$T/stubs/grok"   # no test ever reaches the real Grok
expect() { if eval "$2"; then echo "ok $1"; else echo "FAIL $1"; fi; }
start_kuma() {   # fake Uptime Kuma push endpoint; each push lands in $T/kuma.log as decoded 'status=.. msg=..'
    python3 - "$T/kuma.log" >/dev/null 2>&1 <<'PY' &
import http.server, sys, socketserver, urllib.parse
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        log.write("status=%s msg=%s\n" % (q.get("status", [""])[0], q.get("msg", [""])[0])); self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); open(sys.argv[1] + ".port", "w").write(str(s.server_address[1])); s.serve_forever()
PY
    KUMA_PID=$!; for _ in $(seq 50); do [ -s "$T/kuma.log.port" ] && break; sleep 0.1; done
    KUMA_URL="http://127.0.0.1:$(cat "$T/kuma.log.port")/api/push/TESTTOKEN"
}
