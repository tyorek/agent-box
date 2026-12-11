#!/bin/bash
# agent-box-platform 0019: stories.py posts the facts of new stories at once and every 5 minutes, and the model judges
# at most hourly (or at once for a new high/critical story). Offline: fake Discord, stub model, findings.jsonl as events.
. "$(dirname "$0")/lib.sh"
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
DPID=$!; trap 'kill $DPID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/discord.log.port" ] && break; sleep 0.1; done
cat > "$T/stubs/llm-report" <<'SH'
#!/bin/bash
while [ $# -gt 0 ]; do case "$1" in --report) r="$2"; shift;; esac; shift; done
echo x >> "$STUBLOG"; printf 'Nothing actionable\n\n**What happened** x\n\n---\n_Written by stub_\n' > "$r"
SH
chmod +x "$T/stubs/llm-report"; export STUBLOG="$T/stub.log"; : > "$STUBLOG"
echo "DISCORD_WEBHOOK_CS_GOVERNANCE=http://127.0.0.1:$(cat "$T/discord.log.port")/hook" > "$AGENT_ENV"
mkdir -p "$T/engine"
cat > "$T/runstories.py" <<'PY'
import datetime as dt, json, os, sys
sys.path.insert(0, sys.argv[1] + "/attack-stories"); os.chdir(sys.argv[1] + "/attack-stories")
import stories as S
S.CFG.update(llm_report=sys.argv[2], llm_think=0, engine_dir=sys.argv[3], include_learn_findings=False, min_events=2)
S.indexer_alerts = lambda *a, **k: []
S.hcms_upgrade_windows = lambda e: []
S.write_dashboard = lambda *a, **k: None
S.env = lambda: dict(os.environ)
sys.argv = ["stories.py"]
S.main()
PY
add() {  # add IP SEVERITY MINUTES_AGO : two findings for one entity (a story)
  python3 - "$T/engine/findings.jsonl" "$1" "$2" "$3" <<'PY'
import datetime as dt, json, sys
p, ip, sev, ago = sys.argv[1:5]
with open(p, "a") as f:
    for i in range(2):
        t = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=int(ago) - i)).isoformat()
        f.write(json.dumps({"anomaly_engine": {"detector": "d" + str(i), "event_time": t, "severity": sev, "entity": ip, "summary": "finding " + ip + str(i), "attack": ["T1046"], "evidence": {"src": ip}}}) + "\n")
PY
}
go() { python3 "$T/runstories.py" "$AGENTS_DIR" "$T/stubs/llm-report" "$T/engine" > "$T/out.log" 2>&1; }
posts() { grep -c . "$T/discord.log"; }
add 203.0.113.5 high 30; go
expect "first run: the facts are posted before judging" "[ \$(posts) = 1 ] && grep -q 'detected.*judgement follows' '$T/discord.log'"
expect "first run: the model judged the story (first run is due)" "[ \$(grep -c . '$STUBLOG') = 1 ]"
expect "first run: the post says how old the newest event is" "grep -q '203.0.113.5' '$T/discord.log'"
expect "first run: last_status lists what was judged for the follow-up" "grep -q '\"judged\"' '$AGENTS_DIR/attack-stories/last_status.json'"
go
expect "second run, nothing new: nothing posted, nothing judged" "[ \$(posts) = 1 ] && [ \$(grep -c . '$STUBLOG') = 1 ]"
add 198.51.100.7 low 20; go
expect "a new low story is not posted (floor is high)" "[ \$(posts) = 1 ] && ! grep -q '198.51.100.7' '$T/discord.log'"
expect "a new low story is not judged until the hourly judge is due" "[ \$(grep -c . '$STUBLOG') = 1 ] && grep -q 'not due' '$T/out.log'"
go
expect "the next 5-minute run still does not post it" "[ \$(posts) = 1 ]"
python3 -c "
import json, datetime as dt
p='$AGENTS_DIR/attack-stories/judged_at.json'; json.dump({'at': (dt.datetime.now(dt.timezone(dt.timedelta(hours=-6))) - dt.timedelta(minutes=90)).isoformat()}, open(p,'w'))"
go
expect "an hour later the pending story is judged" "[ \$(grep -c . '$STUBLOG') = 2 ]"
expect "judging a low story posts nothing and leaves nothing for the follow-up" "[ \$(posts) = 1 ] && grep -q '\"judged\": \[\]' '$AGENTS_DIR/attack-stories/last_status.json'"
add 192.0.2.99 high 5; go
expect "a new high story is posted and judged at once" "[ \$(posts) = 2 ] && [ \$(grep -c . '$STUBLOG') = 3 ]"
python3 - "$AGENTS_DIR" > "$T/verdict.out" <<'PY'
import sys; sys.path.insert(0, sys.argv[1] + "/attack-stories")
from stories import verdict_for
line = "Needs attention: aaaaaaaaaa (Dec 11): scan; then login; bbbbbbbbbb (Dec 11): noisy low"
print(verdict_for(line, {"aaaaaaaaaa"})); print(verdict_for(line, set()))
PY
expect "the follow-up verdict drops stories under the floor" "[ \"\$(head -1 '$T/verdict.out')\" = 'Needs attention: aaaaaaaaaa (Dec 11): scan; then login' ] && [ \"\$(tail -1 '$T/verdict.out')\" = 'Nothing actionable' ]"
# the files this adds are runtime data: the installer must neither list them as unexpected nor prune them
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"; . "$ROOT_DIR/deploy/lib.sh"
mkdir -p "$T/stage/deploy" "$T/stage/attack-stories" "$T/live/attack-stories"; cp "$ROOT_DIR/deploy/runtime-paths" "$T/stage/deploy/"
touch "$T/live/attack-stories/"{facts.json,facts.lock,judged_at.json,judge.lock}
expect "facts-first runtime files are not unexpected on the box" "[ -z \"\$(unexpected_files '$T/stage' '$T/live')\" ]"
