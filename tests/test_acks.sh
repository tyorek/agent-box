#!/bin/bash
# Alarm acknowledgments: agentlib store, bin/ack, wazuh-triage and attack-stories honouring them, the supervisor tool.
. "$(dirname "$0")/lib.sh"
A="$AGENTS_DIR/bin/ack"
"$A" set wazuh-triage '5763|pibox' active_review "checking fail2ban" >/dev/null
expect "set + get round-trips" "\"$A\" get wazuh-triage '5763|pibox' | grep -q active_review"
"$A" set wazuh-triage '5710|*' handled "ssh scanners, blocked" >/dev/null
expect "a glob ack covers matching ids" "\"$A\" get wazuh-triage '5710|buauth' | grep -q handled"
expect "no ack -> exit 1" "! \"$A\" get wazuh-triage '1|x' >/dev/null"
expect "bad status refused" "! \"$A\" set wazuh-triage x bogus 2>/dev/null"
expect "list --open hides handled" "\"$A\" list --open | grep -q 5763 && ! \"$A\" list --open | grep -q 5710"
"$A" set wazuh-triage '5763|pibox' handled "fixed" >/dev/null
expect "history keeps the earlier status" "python3 -c \"import json;d=json.load(open('$AGENTS_DIR/state/acks.json'));h=d['wazuh-triage:5763|pibox']['history'];assert h[-1]['status']=='active_review'\""

# apply_acks: handled + nothing newer drops out; handled + newer stays with a note; review states annotate
python3 - "$AGENTS_DIR" > "$T/apply.out" <<'PY'
import json, sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "lib")); import agentlib
agentlib.ack_set("demo", "old", "handled", "done"); agentlib.ack_set("demo", "rev", "pending_review", "later")
items = [{"id": "old", "latest": "2000-01-01T00:00:00.000Z"}, {"id": "newer", "latest": "2999-01-01T00:00:00Z"},
         {"id": "rev", "latest": "2000-01-01T00:00:00+0000"}, {"id": "none", "latest": "2000-01-01T00:00:00Z"}]
agentlib.ack_set("demo", "newer", "handled", "was quiet")
kept, dropped = agentlib.apply_acks("demo", items)
print(json.dumps({"dropped": dropped, "ids": [k["id"] for k in kept], "rev": kept[1].get("ack"), "newer": kept[0].get("ack_note", "")}))
PY
expect "apply_acks drops handled-and-quiet, keeps the rest" "grep -q '\"dropped\": 1, \"ids\": \[\"newer\", \"rev\", \"none\"\]' '$T/apply.out'"
expect "review status carried as a label" "grep -q '\"rev\": \"pending review\"' '$T/apply.out'"
expect "handled with newer activity says so" "grep -q 'new activity after it was marked handled' '$T/apply.out'"

# wazuh-triage end to end with stubbed curl and llm-report
cat > "$T/stubs/curl" <<'SH'
#!/bin/bash
cat <<'J'
{"hits":{"hits":[
 {"_source":{"@timestamp":"2000-01-01T01:00:00.000Z","rule":{"id":"5710","level":10,"description":"ssh scan"},"agent":{"name":"buauth","ip":"10.20.0.9"}}},
 {"_source":{"@timestamp":"2000-01-01T01:00:00.000Z","rule":{"id":"5763","level":10,"description":"brute force"},"agent":{"name":"pibox","ip":"192.168.5.5"}}},
 {"_source":{"@timestamp":"2000-01-01T01:00:00.000Z","rule":{"id":"999","level":12,"description":"new thing"},"agent":{"name":"siem","ip":"192.168.5.12"}}}]}}
J
SH
chmod +x "$T/stubs/curl"
mv "$AGENTS_DIR/bin/llm-report" "$AGENTS_DIR/bin/llm-report.real"
printf '#!/bin/bash\nwhile [ $# -gt 0 ]; do case "$1" in --input) cp "$2" "%s/triage-input.json";; --report) echo "Nothing actionable" > "$2";; esac; shift; done\n' "$T" > "$AGENTS_DIR/bin/llm-report"
chmod +x "$AGENTS_DIR/bin/llm-report"
printf 'WAZUH_INDEXER_URL=http://x\nWAZUH_INDEXER_USER=u\nWAZUH_INDEXER_PASS=p\n' > "$AGENT_ENV"
"$AGENTS_DIR/wazuh-triage/run.sh" > "$T/wt.log" 2>&1
expect "wazuh-triage leaves out the handled group (5710|*, quiet since)" "! grep -q '5710' '$T/triage-input.json'"
expect "wazuh-triage leaves out 5763|pibox once it is handled with nothing newer" "! grep -q '5763' '$T/triage-input.json'"
expect "wazuh-triage keeps the unacknowledged group with its id" "grep -q '\"id\": \"999|siem\"' '$T/triage-input.json'"
expect "wazuh-triage logs what it left out" "grep -qs '2 group(s) marked handled' '$AGENTS_DIR/wazuh-triage/logs/cron.log' || grep -q '2 group(s) marked handled' '$T/wt.log'"
mv "$AGENTS_DIR/bin/llm-report.real" "$AGENTS_DIR/bin/llm-report"

# supervisor tool: refuses without an ack request in the message, records with one
mkdir -p "$T/home/agents/supervisor/logs"; cp "$AGENTS_DIR/agents.json" "$T/home/agents/"
cd "$AGENTS_DIR/supervisor" && SUPERVISOR_HOME="$T/home" SUPERVISOR_DIR="$T/home/agents/supervisor" timeout 30 python3 -c "
import sys; sys.argv=['server.py']
src=open('server.py').read(); cut=src.index('def kuma_loop')
g={'__file__':'server.py','__name__':'chk'}; exec(compile(src[:cut],'server.py','exec'),g)
src2=src[cut:]; exec(compile(src2[:src2.index('# ---------------------------------------------------------------- internet')],'server.py','exec'),g)
print(g['t_ack_alarm']('attack-stories','abc123','handled','x','what does story abc123 say?'))
print(g['t_ack_alarm']('attack-stories','abc123','active_review','checking','mark story abc123 as active review'))
print(g['t_list_acks']('attack-stories'))" > "$T/sup.out" 2>&1
expect "supervisor refuses an ack the message didn't ask for" "grep -q '^REFUSED' '$T/sup.out'"
expect "supervisor records an ack when asked" "grep -q 'Recorded attack-stories:abc123 as active review' '$T/sup.out' && \"$A\" get attack-stories abc123 | grep -q active_review"
expect "list_acks shows it" "grep -q 'attack-stories:abc123	active review' '$T/sup.out'"

# attack-stories: ack fields on stories, quiet flags
python3 - "$AGENTS_DIR" > "$T/st.out" 2>&1 <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "lib")); import agentlib
sys.path.insert(0, os.path.join(sys.argv[1], "attack-stories")); import stories as S
agentlib.ack_set("attack-stories", "s1", "handled", "fp"); agentlib.ack_set("attack-stories", "s2", "handled", "was fp")
agentlib.ack_set("attack-stories", "s3", "pending_review", "later")
st = S.annotate_acks([{"id": "s1", "last": "2000-01-01T00:00:00Z"}, {"id": "s2", "last": "2999-01-01T00:00:00Z"},
                      {"id": "s3", "last": "2999-01-01T00:00:00Z"}, {"id": "s4", "last": "2999-01-01T00:00:00Z"}])
print(json.dumps([[x["id"], x.get("ack"), x.get("ack_quiet")] for x in st]))
PY
expect "story handled and quiet -> ack_quiet" "grep -q '\[\"s1\", \"handled\", true\]' '$T/st.out'"
expect "story handled but newer events -> not quiet" "grep -q '\[\"s2\", \"handled\", false\]' '$T/st.out'"
expect "story pending review -> quiet (never pages)" "grep -q '\[\"s3\", \"pending review\", true\]' '$T/st.out'"
expect "story without ack untouched" "grep -q '\[\"s4\", null, null\]' '$T/st.out'"

# an ack takes effect at once: the monitor goes up when every paged story is acked, and not before
start_kuma
echo "KUMA_PUSH_ATTACK_STORIES=$KUMA_URL" > "$AGENT_ENV"
S="$AGENTS_DIR/attack-stories/last_status.json"
echo '{"alert": true, "ids": ["p1"], "alert_ids": ["p1", "p2"]}' > "$S"
"$A" set attack-stories p1 pending_review "looking" >/dev/null
expect "one of two paged stories acked -> monitor left down" "! grep -q status=up '$T/kuma.log' 2>/dev/null"
"$A" set attack-stories p2 active_review "still open" >/dev/null
expect "all paged stories acked -> monitor pushed up" "grep -q 'status=up msg=acknowledged: p1,p2' '$T/kuma.log'"
expect "last status no longer alerting" "grep -q '\"alert\": false' '$S'"
rm -f "$S"
expect "no last status (run in progress) -> ack still succeeds" "\"$A\" set attack-stories p3 handled x >/dev/null"

