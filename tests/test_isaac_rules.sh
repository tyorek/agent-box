#!/bin/bash
# isaac: known-good addresses, the added hosts, and the rule checks and auto-deploy (0008 decision 14), offline.
. "$(dirname "$0")/lib.sh"
I="$AGENTS_DIR/isaac/isaac.py"
cp "$ROOT/anomaly-engine/config.json" "$T/eng.json"
export ISAAC_ENGINE_CONFIG="$T/eng.json" ISAAC_AGENTS="$AGENTS_DIR/agents.json" ISAAC_CONFIG="$AGENTS_DIR/isaac/config.json"
export ISAAC_FINDINGS="$T/findings.jsonl" ISAAC_CHANGE_WINDOW="$T/cw.tsv"
printf 'start\tend\twho\thosts\twhat\tref\n2026-12-19 05:00\t2026-12-19 06:00\tclaude\tCT 120 hcms\tdeploy\tx 1\n2026-12-19 05:00\t2026-12-19 06:00\tlabadmin\tnextcloud VM 108\tupdate\tx 2\n2026-12-19 05:00\t2026-12-19 06:00\tlabadmin\tadmin phone\tlogin\tx 3\n' > "$T/cw.tsv"
cat > "$T/findings.jsonl" <<'J'
{"anomaly_engine":{"detector":"fanout","severity":"high","attack":"T1046","entity":"9.9.9.10","summary":"scan","evidence":{"src":"9.9.9.10","dst":"10.20.0.2"},"event_time":"2026-12-19T10:30:00-06:00","mode":"active"}}
{"anomaly_engine":{"detector":"fanout","severity":"high","attack":"T1046","entity":"128.199.182.55","summary":"scan","evidence":{"src":"128.199.182.55","dst":"10.20.0.7"},"event_time":"2026-12-19T10:30:00-06:00","mode":"active"}}
J
j() { python3 -I "$I" "$@" --json; }
f() { j "$@" | python3 -c 'import json,sys;print(json.load(sys.stdin)["verdict"])'
}
expect "known-good public address with no finding = Ours" "[ \"\$(f 9.9.9.10 10.20.0.2 --time 2026-12-19T08:00)\" = Ours ]"
expect "known-good is never auto-acknowledged" "j 9.9.9.10 10.20.0.2 --time 2026-12-19T08:00 | grep -q '\"auto_ack\": false'"
expect "known-good with a high finding on the pair = Can't tell" "[ \"\$(f 9.9.9.10 10.20.0.2 --time 2026-12-19T11:00)\" = \"Can't tell\" ]"
expect "another external address with the same finding stays Not ours" "[ \"\$(f 128.199.182.55 10.20.0.7 --time 2026-12-19T11:00)\" = 'Not ours' ]"
expect "an unlisted external address stays Can't tell" "[ \"\$(f 93.184.215.14 10.20.0.2 --time 2026-12-19T08:00)\" = \"Can't tell\" ]"
expect "change window naming hcms explains CT 120" "[ \"\$(f 192.168.99.3 192.168.99.12 --time 2026-12-19T05:30)\" = Ours ]"
expect "change window naming nextcloud explains 192.168.20.2" "[ \"\$(f 192.168.5.9 192.168.20.2 --time 2026-12-19T05:30)\" = Ours ]"
expect "change window naming the admin phone explains 192.168.20.8" "[ \"\$(f 192.168.20.8 192.168.5.1 --time 2026-12-19T05:30)\" = Ours ]"
expect "the phone's dynamic lease is not the admin phone" "[ \"\$(f 192.168.20.13 192.168.5.1 --time 2026-12-19T05:30)\" = \"Can't tell\" ]"
S='alert ip 128.199.182.55 any -> $HOME_NET any (msg:"isaac: x"; classtype:attempted-recon; sid:9100123; rev:1;)'
W='<group name="isaac,"><rule id="190123" level="10"><if_group>suricata</if_group><field name="src_ip">^45\.83\.64\.9$</field><description>d</description></rule></group>'
cat > "$T/r.py" <<'PY'
import sys, json, subprocess
sys.path.insert(0, sys.argv[1] + "/isaac")
import ruletest as t
cfg = json.load(open(sys.argv[1] + "/isaac/config.json"))
for _k in ("wazuh", "suricata"):
    cfg["rule_test"][_k]["enabled"] = False   # the shipped config has them on
S, W = sys.argv[2], sys.argv[3]
st = t.structure(S, W, "128.199.182.55", cfg)
assert st["suricata"][0] and st["wazuh"][0], st
bad = lambda s=S, w=W: t.structure(s, w, "128.199.182.55", cfg)
assert not bad(s=S.replace("alert ip", "drop ip"))["suricata"][0]
assert not bad(s=S.replace("sid:9100123", "sid:5"))["suricata"][0]
assert not bad(s=S + "\nalert ip 1.1.1.1 any -> any any (sid:9100124;)")["suricata"][0]
assert not bad(w=W.replace('level="10"', 'level="12"'))["wazuh"][0]
assert not bad(w=W.replace('id="190123"', 'id="100001"'))["wazuh"][0]
assert not bad(w=W.replace("</group>", "<active-response/></group>"))["wazuh"][0]
assert not bad(w="<group><rule id=")["wazuh"][0]
calls = []
class R:
    def __init__(s, rc=0, out="ok"): s.returncode = rc; s.stdout = out; s.stderr = ""
def run_ok(cmd, **k): calls.append(cmd[-1]); return R()
def run_fail(cmd, **k): calls.append(cmd[-1]); return R(1, "logtest did not fire")
# not configured: nothing is sent
r = t.process(S, W, "128.199.182.55", cfg, run=run_ok)
assert not calls and "not configured" in r["wazuh"]["status"] and not r["wazuh"]["deployed"], r
on = json.loads(json.dumps(cfg))
for k in ("wazuh", "suricata"):
    on["rule_test"][k].update(enabled=True, host="t.test")
r = t.process(S, W, "128.199.182.55", on, run=run_ok)
assert calls == ["test-suricata", "test-wazuh", "deploy-wazuh"], calls
assert r["wazuh"]["deployed"] and not r["suricata"]["deployed"] and "needs the admin" in r["suricata"]["status"], r
calls.clear(); r = t.process(S, W, "128.199.182.55", on, run=run_fail)
assert "deploy-wazuh" not in calls and not r["wazuh"]["deployed"] and "failed" in r["wazuh"]["status"], (calls, r)
calls.clear(); r = t.process(S.replace("alert ip", "drop ip"), W.replace('level="10"', 'level="14"'), "128.199.182.55", on, run=run_ok)
assert not calls and "needs approval" in r["suricata"]["status"] and "needs approval" in r["wazuh"]["status"], (calls, r)
def boom(cmd, **k): raise OSError("no route")
r = t.process(S, W, "128.199.182.55", on, run=boom)
assert not r["wazuh"]["deployed"] and "failed" in r["wazuh"]["status"], r
print("py ok")
PY
expect "ruletest: structure, gates and deploy order" "[ \"\$(python3 -I '$T/r.py' '$AGENTS_DIR' '$S' '$W' 2>&1 | tail -1)\" = 'py ok' ]"
python3 -c "import json,sys;c=json.load(open(sys.argv[1]));c['rule_test']['wazuh']['enabled']=False;json.dump(c,open(sys.argv[2],'w'))" "$AGENTS_DIR/isaac/config.json" "$T/off.json"
ISAAC_CONFIG="$T/off.json" python3 -I "$I" 128.199.182.55 10.20.0.7 --time 2026-12-19T11:00 --propose "$T/prop" >/dev/null
expect "--propose records the rule check status in the proposal file" "grep -q 'not configured' $T/prop/*.md"
# forced commands on the targets, with stub tools
mkdir -p "$T/ossec"; printf '<group name="old"/>\n' > "$T/ossec/isaac_rules.xml"
printf '#!/bin/bash\ncat >/dev/null\nif [ -n "$LT_FIRE" ]; then echo "**Rule id: '"'"'190123'"'"'"; fi\nexit 0\n' > "$T/stubs/logtest"; chmod +x "$T/stubs/logtest"
printf '#!/bin/bash\necho reload >> "$T/reload.log"\n' > "$T/stubs/wcontrol"; chmod +x "$T/stubs/wcontrol"
wz() { printf '%s\n---SAMPLE---\n{"event_type":"alert"}' "$W" | env ISAAC_RULES_FILE="$T/ossec/isaac_rules.xml" ISAAC_LOGTEST="$T/stubs/logtest" ISAAC_RELOAD="$T/stubs/wcontrol" SSH_ORIGINAL_COMMAND="$1" T="$T" "${@:2}" python3 -I "$AGENTS_DIR/isaac/targets/isaac-rules-wazuh"; }
expect "wazuh target rejects any other verb" "wz 'rm -rf /' >/dev/null; [ \$? -eq 126 ]"
expect "wazuh target: test with a firing rule restores the old file" "LT_FIRE=1 wz test-wazuh | grep -q 'logtest fired' && grep -q old $T/ossec/isaac_rules.xml && [ ! -e $T/reload.log ]"
expect "wazuh target: a rule that does not fire is not deployed and the old file stays" "! wz deploy-wazuh >/dev/null && grep -q old $T/ossec/isaac_rules.xml"
expect "wazuh target: deploy of a firing rule keeps it and reloads" "LT_FIRE=1 wz deploy-wazuh | grep -q 'deployed rule 190123' && grep -q 190123 $T/ossec/isaac_rules.xml && [ -e $T/reload.log ]"
printf '#!/bin/sh\nexit 0\n' > "$T/stubs/suricata"; chmod +x "$T/stubs/suricata"
expect "suricata target rejects any other verb" "echo \"\$S\" | SSH_ORIGINAL_COMMAND=deploy-suricata sh '$AGENTS_DIR/isaac/targets/isaac-rules-suricata' >/dev/null; [ \$? -eq 126 ]"
expect "suricata target rejects a non-alert line" "echo 'drop ip any any -> any any (sid:1;)' | SSH_ORIGINAL_COMMAND=test-suricata sh '$AGENTS_DIR/isaac/targets/isaac-rules-suricata' | grep -q 'not an alert'"
