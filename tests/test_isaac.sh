#!/bin/bash
# isaac/isaac.py: verdicts for address pairs, offline (fixtures only).
. "$(dirname "$0")/lib.sh"
I="$AGENTS_DIR/isaac/isaac.py"
cp "$ROOT/anomaly-engine/config.json" "$T/eng.json" 2>/dev/null || cp "$ROOT/../tests/eng.json" "$T/eng.json"
export ISAAC_ENGINE_CONFIG="$T/eng.json" ISAAC_AGENTS="$AGENTS_DIR/agents.json" ISAAC_CONFIG="$AGENTS_DIR/isaac/config.json"
export ISAAC_FINDINGS="$T/findings.jsonl" ISAAC_CHANGE_WINDOW="$T/cw.tsv"
printf 'start\tend\twho\thosts\twhat\tref\n2026-12-18 05:50\t2026-12-18 06:30\tclaude\tCT 107 agent box\tdeploy engine\tanomaly-engine 0023\n' > "$T/cw.tsv"
cat > "$T/findings.jsonl" <<'J'
{"anomaly_engine":{"detector":"beacon","severity":"critical","attack":"T1071","entity":"192.168.20.6","summary":"beacon","evidence":{"src":"192.168.20.6","dst":"192.168.5.12"},"event_time":"2026-12-18T10:40:00-06:00","mode":"active"}}
{"anomaly_engine":{"detector":"fanout","severity":"high","attack":"T1046","entity":"128.199.182.55","summary":"port scan","evidence":{"src":"128.199.182.55","dst":"10.20.0.7"},"event_time":"2026-12-18T10:30:00-06:00","mode":"active"}}
J
v() { python3 -I "$I" "$@" --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["verdict"])'; }

expect "change-window row covering the time and host = Ours" "[ \"\$(v 192.168.99.3 192.168.5.12 --time 2026-12-18T06:00)\" = Ours ]"
expect "every-5-minute agents (anomaly-engine, attack-stories) never explain a pair" "[ \"\$(v 192.168.5.9 192.168.99.3 --time 2026-12-18T07:07)\" = \"Can't tell\" ]"
expect "declared maintenance (Wazuh agent to manager 1514) = Ours" "[ \"\$(v 192.168.20.7 192.168.5.12 --port 1514 --time 2026-12-18T07:07)\" = Ours ]"
expect "agent box inside an agents.json cron slot = Ours" "[ \"\$(v 192.168.99.3 192.168.5.4 --time 2026-12-18T02:16)\" = Ours ]"
expect "external source with a high attack finding = Not ours" "[ \"\$(v 128.199.182.55 10.20.0.7 --time 2026-12-18T11:00)\" = 'Not ours' ]"
expect "external pair with no finding = Can't tell (regularity never clears)" "[ \"\$(v 208.67.222.222 10.20.0.7 --time 2026-12-18T11:00)\" = \"Can't tell\" ]"
expect "finding outside the 24 h look-back is ignored" "[ \"\$(v 128.199.182.55 10.20.0.7 --time 2026-12-20T11:00)\" = \"Can't tell\" ]"
expect "multicast endpoint = Can't tell" "[ \"\$(v 192.168.5.9 224.0.0.251 --time 2026-12-18T07:07)\" = \"Can't tell\" ]"
expect "a finding about another host does not touch a declared pair" "[ \"\$(v 192.168.20.7 192.168.5.12 --port 1514 --time 2026-12-18T10:45)\" = Ours ]"
python3 -I "$I" 128.199.182.55 10.20.0.7 --time 2026-12-18T11:00 >/dev/null; expect "exit code 2 for Not ours" "[ \$? -eq 2 ]"
expect "ULA and delegated GUA count as local" "python3 -I -c \"import sys,json;sys.path.insert(0,'$AGENTS_DIR/isaac');import isaac as i;n=i.parse_nets(json.load(open('$T/eng.json')));assert i.classify('fd12:3456:789a:20::5',n)=='local' and i.classify('2001:db8:4a00:1f80::9',n)=='local' and i.classify('2606:4700::1',n)=='external'\""
expect "cron matcher: */5 and ranges" "python3 -I -c \"import sys,datetime as d;sys.path.insert(0,'$AGENTS_DIR/isaac');import isaac as i;t=d.datetime(2026,12,18,7,7);assert i.cron_match('2-57/5 * * * *',t) and not i.cron_match('3-58/5 * * * *',t) and i.cron_match('0 0,12 * * *',d.datetime(2026,12,18,12,0))\""
expect "recorded reason plus a critical finding on the same pair = Can't tell" "[ \"\$(v 192.168.20.6 192.168.5.12 --port 1514 --time 2026-12-18T10:45)\" = \"Can't tell\" ]"
mkdir -p "$AGENTS_DIR/state"
python3 -I "$I" 192.168.20.7 192.168.5.12 --port 1514 --time 2026-12-18T07:07 --ack demo X1 >/dev/null
expect "--ack writes handled for an exact declared match" "python3 -I '$AGENTS_DIR/bin/ack' get demo X1 | grep -q handled"
python3 -I "$I" 192.168.99.3 192.168.5.12 --time 2026-12-18T06:00 --ack demo X2 >/dev/null
expect "--ack writes nothing for a change-window match" "! python3 -I '$AGENTS_DIR/bin/ack' get demo X2"
python3 -I "$I" 128.199.182.55 10.20.0.7 --time 2026-12-18T11:00 --ack demo X3 >/dev/null
expect "--ack writes nothing for Not ours" "! python3 -I '$AGENTS_DIR/bin/ack' get demo X3"
cat > "$T/npm.log" <<'L'
[18/Dec/2026:10:31:00 +0000] - 200 200 - GET https proxy.example.com "/index.html" [Client 128.199.182.55] [Length 738] [Gzip -] [Sent-to 10.0.0.1] "curl" "-"
[18/Dec/2026:10:31:01 +0000] - 404 404 - GET https proxy.example.com "/.env" [Client 128.199.182.55] [Length 10] [Gzip -] [Sent-to 10.0.0.1] "curl" "-"
[18/Dec/2026:10:32:00 +0000] - 200 200 - GET https proxy.example.com "/x" [Client 8.8.8.8] [Length 5] [Gzip -] [Sent-to 10.0.0.1] "curl" "-"
L
pyx() { python3 -I -c "import sys,json;sys.path.insert(0,'$AGENTS_DIR/isaac');import external as e;$1"; }
expect "npm_exposure counts only 2xx to that client" "[ \"\$(pyx \"print(e.npm_exposure('128.199.182.55',['$T/npm.log'])['ok_responses'])\")\" = 1 ]"
expect "npm_exposure says so when it has no log" "pyx \"assert 'unavailable' in e.npm_exposure('128.199.182.55',[])\""
expect "geo reads country and alert count from the indexer answer" "pyx \"r=e.geo('128.199.182.55',{},search=lambda env,q:{'hits':{'total':{'value':7},'hits':[{'_source':{'GeoLocation':{'country_name':'France'},'rule':{'description':'scan'}}}]}});assert r['country']=='France' and r['alerts']==7\""
expect "geo failure leaves the verdict standing" "pyx \"assert 'unavailable' in e.geo('128.199.182.55',{})\""
python3 -I "$I" 128.199.182.55 10.20.0.7 --time 2026-12-18T11:00 --propose "$T/prop" >/dev/null
expect "--propose writes a Suricata and a Wazuh rule for Not ours" "grep -q 'alert ip 128.199.182.55' $T/prop/*.md && grep -q '<mitre><id>T1046' $T/prop/*.md"
python3 -I "$I" 208.67.222.222 10.20.0.7 --time 2026-12-20T11:00 --propose "$T/prop2" >/dev/null
expect "--propose writes nothing for Can't tell" "[ ! -e $T/prop2 ]"
expect "--context on an external pair never fails the verdict" "python3 -I '$I' 128.199.182.55 10.20.0.7 --time 2026-12-18T11:00 --context --npm-log '$T/npm.log' | grep -q 'npm:'"
printf '#!/bin/bash\ncat <<L\n[18/Dec/2026:10:31:00 +0000] - 200 200 - GET https proxy.example.com "/index.html" [Client 128.199.182.55] [Length 738] [Gzip -] [Sent-to 10.0.0.1] "curl" "-"\nL\n' > "$T/stubs/ssh"; chmod +x "$T/stubs/ssh"
expect "isaac asks the NPM host over ssh when npm_ssh is set and no log path is given" "python3 -I '$I' 128.199.182.55 10.20.0.7 --time 2026-12-18T11:00 --context | grep -q \"'via': 'ssh', 'ok_responses': 1\""
expect "npm_exposure_ssh refuses a non-address" "pyx \"assert 'unavailable' in e.npm_exposure_ssh('1.1.1.1; ls',{})\""
