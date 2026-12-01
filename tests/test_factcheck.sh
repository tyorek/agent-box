#!/bin/bash
# lib/factcheck.py and llm-report --check-facts: the 2026-11-30 093fe22359 summary is caught, a faithful one passes,
# a failing draft gets one retry, and a draft that fails twice is never delivered (fake local model, stub claude).
. "$(dirname "$0")/lib.sh"
python3 - "$AGENTS_DIR" > "$T/fc.out" 2>&1 <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1] + "/lib"); import factcheck as f
src = json.dumps({"story": {"id": "093fe22359", "severity": "medium", "tactics": ["Reconnaissance", "Credential Access", "Discovery"],
      "max_level": 10, "entities": ["ip:128.199.182.55", "ip:2001:db8:4a00:1f01::9"],
      "timeline": [{"ts": "2026-11-30T13:21:05.000Z", "time_cst": "07:21", "rule": "100521", "level": 5,
                    "desc": "NPM: 401 on example.com/.vscode/sftp.json from 128.199.182.55", "techniques": ["T1110"]},
                   {"ts": "2026-11-30T13:21:30+00:00", "rule": "100524", "level": 10, "techniques": ["T1110"]}]}})
def t(name, cond): print(("ok " if cond else "FAIL ") + name)
bad = ("The story for ID 093fe22359 is a High severity event involving Initial Access and Command and Control. "
       "Timeframe: Nov 30 07:15-07:15 CST. Severity: High (Level 7). A connection from 128.199.182.55 to an internal host.")
p = f.check(bad, src)
t("the 2026-11-30 summary is caught: invented tactics, time, level and severity",
  p == ["tactic Initial Access", "tactic Command and Control", "time 07:15", "level 7", "severity high"])
good = ("A scanner at 128.199.182.55 requested config files such as /.vscode/sftp.json at 07:21 CST (7:21 AM, 13:21 UTC); "
        "every request got a 401 (rule 100521, level 5) and rule 100524 (level 10) fired. Medium severity; "
        "Reconnaissance and Credential Access per T1110. Seen from 2001:db8:4a00:1f01::9 too.")
t("a faithful summary passes (CST, 12-hour and UTC times, levels, rules, IPv4 and IPv6)", f.check(good, src) == [])
t("an invented IP, id, technique and rule are caught",
  f.check("10.20.0.9 hit story 5faf289047 with T1059.001 (rule 100525)", src) == ["IP 10.20.0.9", "id 5faf289047", "technique T1059.001", "rule 100525"])
t("an invented IPv6 is caught; a clock time with seconds is not taken for IPv6",
  f.check("from fd12:3456:789a:20::5 at 07:21:05", src) == ["IP fd12:3456:789a:20::5"])
t("ordinary words that are also tactic names are not checked", f.check("Execution of the plan had little impact; discovery took a while.", src) == [])
t("CDT conversion accepted (summer timestamps)", f.check("at 08:21", src) == [])
PY
while read -r l; do echo "$l"; done < "$T/fc.out"

# ---- llm-report --check-facts end to end, fake Ollama /v1/messages that answers from a queue
D="$T/job"; mkdir -p "$D/reports"
printf '# job\n@%s/lib/prompts/common.md\n\n## Report\nFirst line `Nothing actionable` or `Needs attention: ` and a reason.\n' "$AGENTS_DIR" > "$D/CLAUDE.md"
echo '{"story": {"id": "093fe22359", "severity": "medium", "max_level": 10, "entities": ["ip:128.199.182.55"], "timeline": [{"ts": "2026-11-30T13:21:05Z", "time_cst": "07:21", "level": 5}]}}' > "$D/in.json"
python3 - "$T/llm" >/dev/null 2>&1 <<'PY' &
import http.server, json, socketserver, sys, os
d = sys.argv[1]; os.makedirs(d, exist_ok=True)
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        q = sorted(x for x in os.listdir(d) if x.startswith("q"))
        text = open(os.path.join(d, q[0])).read() if q else "Nothing actionable"
        if q: os.remove(os.path.join(d, q[0]))
        open(os.path.join(d, "calls.log"), "a").write(json.dumps(body["messages"][0]["content"])[-300:] + "\n")
        out = json.dumps({"content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 5}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); open(os.path.join(d, "port"), "w").write(str(s.server_address[1])); s.serve_forever()
PY
LLM_PID=$!; trap 'kill $LLM_PID $KUMA_PID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/llm/port" ] && break; sleep 0.1; done
printf 'LOCAL_LLM_URL=http://127.0.0.1:%s\nLLM_MODE=local\n' "$(cat "$T/llm/port")" > "$AGENT_ENV"
BAD='Needs attention: Initial Access from 128.199.182.55 at 07:15 (level 7)'
GOOD='Needs attention: scanner at 128.199.182.55 probing at 07:21'
run() { (cd "$D" && "$AGENTS_DIR/bin/llm-report" --input in.json --report reports/r.md --task "Judge it." --ok-verdict "Nothing actionable" --check-facts "$@"); }

echo "$BAD" > "$T/llm/q1"; echo "$GOOD" > "$T/llm/q2"
out=$(run); rc=$?
expect "a failing draft gets one corrective retry and the clean retry is the report" "[ $rc -eq 0 ] && grep -q '07:21' '$D/reports/r.md' && ! grep -q 'Initial Access' '$D/reports/r.md' && grep -q 'retry passed' <<<\"\$out\""
expect "the retry tells the model what was not in the input" "tail -1 '$T/llm/calls.log' | grep -q 'not in the input: tactic Initial Access; time 07:15; level 7'"
expect "the report footer says it was fact-checked" "grep -q 'fact-checked' '$D/reports/r.md'"

rm -f "$D/reports/r.md"; echo "$BAD" > "$T/llm/q1"; echo "$BAD" > "$T/llm/q2"
out=$(run); rc=$?
expect "two failing drafts with LLM_MODE=local: no report, exit 1" "[ $rc -eq 1 ] && [ ! -e '$D/reports/r.md' ]"
expect "the rejected draft is kept in reports/.local with what was wrong" "grep -q 'REJECTED: not in the input' '$D/reports/.local/r.md'"

cat > "$T/stubs/claude" <<'SH'
#!/bin/bash
p="$2"; r="${p##*Write the report to }"; r="${r%% and only that file.*}"; printf 'Needs attention: written by claude stub\n' > "$r"
SH
chmod +x "$T/stubs/claude"
printf 'LOCAL_LLM_URL=http://127.0.0.1:%s\nLLM_MODE=auto\n' "$(cat "$T/llm/port")" > "$AGENT_ENV"
rm -rf "$D/reports"; mkdir -p "$D/reports"; echo "$BAD" > "$T/llm/q1"; echo "$BAD" > "$T/llm/q2"
out=$(run); rc=$?
expect "two failing drafts with LLM_MODE=auto escalate to Claude" "[ $rc -eq 0 ] && grep -q 'claude stub' '$D/reports/r.md' && grep -q 'failed the fact check twice' '$D/reports/r.md'"

rm -rf "$D/reports"; mkdir -p "$D/reports"; printf 'LOCAL_LLM_URL=http://127.0.0.1:%s\nLLM_MODE=local\n' "$(cat "$T/llm/port")" > "$AGENT_ENV"
echo "$BAD" > "$T/llm/q1"
(cd "$D" && "$AGENTS_DIR/bin/llm-report" --input in.json --report reports/r.md --task "Judge it." --ok-verdict "Nothing actionable" >/dev/null); rc=$?
expect "without --check-facts nothing changes (other agents unaffected)" "[ $rc -eq 0 ] && grep -q 'Initial Access' '$D/reports/r.md'"
