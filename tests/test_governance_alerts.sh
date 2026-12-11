#!/bin/bash
# agent-box-platform 0018: governance alerts go to the Discord webhook, not to Kuma; with no webhook (or a failed post)
# the old Kuma down remains so nothing goes quiet. Offline: a fake Discord endpoint and a fake Kuma.
. "$(dirname "$0")/lib.sh"
start_kuma
python3 - "$T/discord.log" >/dev/null 2>&1 <<'PY' &
import http.server, sys, socketserver
log = open(sys.argv[1], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        log.write("%s %s\n" % (self.path, body.replace("\n", " "))); self.send_response(500 if self.path == "/fail" else 204); self.end_headers()
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); open(sys.argv[1] + ".port", "w").write(str(s.server_address[1])); s.serve_forever()
PY
DPID=$!; trap 'kill $DPID 2>/dev/null; kill $KUMA_PID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/discord.log.port" ] && break; sleep 0.1; done
D="http://127.0.0.1:$(cat "$T/discord.log.port")"
S="$AGENTS_DIR/attack-stories"
echo '{"time": "t1", "alert": true, "worst": "critical", "ids": ["abc123"], "alert_ids": ["abc123"], "verdict": "caddy reached the SIEM", "events_span": "Dec 08 05:28 CST"}' > "$S/last_status.json"
FIX=$(cat "$S/last_status.json")
run() { echo "$FIX" > "$S/last_status.json"; (cd "$S" && DISCORD_WEBHOOK_CS_GOVERNANCE="$1" python3 notify.py); }
run "$D/hook"; r_ok=$?
run ""; r_unset=$?
run "$D/fail"; r_fail=$?
FIX='{"alert": false}'; run "$D/hook"; r_noalert=$?
expect "a flagged story is posted (exit 0)" "[ $r_ok = 0 ]"
expect "the post carries the story id, severity and span" "grep -q '/hook.*critical.*Dec 08 05:28 CST.*abc123' '$T/discord.log'"
expect "mentions are switched off in the post" "grep -q 'allowed_mentions' '$T/discord.log'"
expect "no webhook set: exit 1 so run.sh falls back to the Kuma down" "[ $r_unset = 1 ]"
expect "a failed post: exit 1 so run.sh falls back" "[ $r_fail = 1 ]"
expect "nothing flagged and nothing new: nothing posted (exit 2)" "[ $r_noalert = 2 ]"
# notify.py posts whatever stories.py listed (the severity floor is applied there, 0020), and a status once
FIX='{"time": "t2", "alert": false, "notify": [{"id": "low001", "severity": "low", "span": "Dec 09 01:00", "events": 3, "tactics": ["Discovery"], "entities": ["10.0.0.5"]}, {"id": "med002", "severity": "medium", "span": "Dec 09 02:00", "events": 5, "tactics": [], "entities": ["host1"]}]}'
: > "$T/discord.log"; run "$D/hook"; r_low=$?; (cd "$S" && DISCORD_WEBHOOK_CS_GOVERNANCE="$D/hook" python3 notify.py); r_again=$?
expect "listed stories are posted (exit 0)" "[ $r_low = 0 ]"
expect "the post lists both ids with their severity" "grep -q 'med002.*medium.*low001.*low\|low001.*low.*med002.*medium' '$T/discord.log'"
expect "the same status is not posted twice" "[ $r_again = 0 ] && [ \$(grep -c . '$T/discord.log') = 1 ]"
# 0019: facts first. post_facts posts the story lines before judging; the follow-up then carries only the judgement.
: > "$T/discord.log"
(cd "$S" && DISCORD_WEBHOOK_CS_GOVERNANCE="$D/hook" python3 -c '
import notify
print(notify.post_facts([{"id": "new001", "severity": "high", "span": "Dec 09 11:00", "events": 4, "tactics": ["Lateral Movement"], "entities": ["10.0.0.9"], "age_min": 20, "late": False},
                         {"id": "old002", "severity": "low", "span": "Dec 08 11:00", "events": 2, "tactics": [], "entities": ["h"], "age_min": 1200, "late": True}], "Dec 10 06:17 CST"))' > "$T/facts.out")
expect "post_facts posts and returns True" "grep -q True '$T/facts.out'"
expect "the facts post lists the stories, worst first, with the detection time" "grep -q 'detected Dec 10 06:17 CST.*new001.*high.*old002.*low' '$T/discord.log'"
expect "a stale story is marked late with its age" "grep -q 'old002.*late, newest event 1200 min old' '$T/discord.log'"
expect "the facts post says the model judgement follows" "grep -q 'judgement follows' '$T/discord.log'"
FIX='{"time": "t3", "alert": false, "judged": ["new001", "old002"], "verdict": "both stories are expected maintenance", "facts_posted": true, "notify": [{"id": "new001", "severity": "high", "span": "Dec 09", "events": 4, "tactics": [], "entities": []}]}'
: > "$T/discord.log"; run "$D/hook"; r_follow=$?
expect "the follow-up is posted (exit 0)" "[ $r_follow = 0 ]"
expect "the follow-up carries the judgement and does not repeat the story lines" "grep -q 'judged.*2 stories.*expected maintenance' '$T/discord.log' && ! grep -q ' events,' '$T/discord.log'"
FIX='{"time": "t4", "alert": false, "new": 1, "verdict": "v", "facts_posted": false, "notify": [{"id": "retry03", "severity": "medium", "span": "Dec 09", "events": 3, "tactics": [], "entities": []}]}'
: > "$T/discord.log"; run "$D/hook"
expect "a failed facts post is retried with the story lines in the follow-up" "grep -q 'retry03.*medium' '$T/discord.log'"
FIX='{"time": "t5", "alert": false, "verdict": "v", "facts_posted": true, "notify": []}'; run "$D/hook"; r_none=$?
expect "no stories and no alert: nothing posted" "[ $r_none = 2 ]"
# run.sh: posted -> Kuma up; not posted -> Kuma down with the verdict
cat > "$T/stubs/stories-run" <<'SH'
SH
for mode in posted fallback; do
  : > "$T/kuma.log"
  cp "$S/stories.py" "$S/stories.py.orig"
  printf 'import json\njson.dump({"alert": True, "worst": "critical", "ids": ["abc123"], "alert_ids": ["abc123"], "verdict": "caddy reached the SIEM", "events_span": "Dec 08"}, open("last_status.json", "w"))\n' > "$S/stories.py"
  { echo "KUMA_PUSH_ATTACK_STORIES=$KUMA_URL"; [ $mode = posted ] && echo "DISCORD_WEBHOOK_CS_GOVERNANCE=$D/hook"; } > "$AGENT_ENV"
  (cd "$S" && AGENT_ENV="$AGENT_ENV" bash run.sh >/dev/null 2>&1)
  mv "$S/stories.py.orig" "$S/stories.py"
  if [ $mode = posted ]; then expect "run.sh: alert posted, Kuma stays up" "grep -q 'status=up msg=ok (alert posted' '$T/kuma.log'"
  else expect "run.sh: no webhook, Kuma goes down with the verdict" "grep -q 'status=down msg=\[critical\]' '$T/kuma.log'"; fi
done
