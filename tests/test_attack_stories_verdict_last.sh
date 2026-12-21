#!/bin/bash
# TIM-70: attack-stories verdict last (explanation first, the admin 2026-12-20), legacy verdict-first still works.
. "$(dirname "$0")/lib.sh"
cat > "$T/server.py" <<'PY'
import http.server, sys, socketserver, json
q = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        parts = [p.strip("\n") for p in open(q).read().split("@@")]
        text = parts[0]
        open(q, "w").write("\n@@\n".join(parts[1:] + parts[:1]))
        out = json.dumps({"choices": [{"message": {"content": text}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); open(sys.argv[1], "w").write(str(s.server_address[1])); s.serve_forever()
PY
python3 "$T/server.py" "$T/port" "$T/queue" >/dev/null 2>&1 &
SPID=$!; trap 'kill $SPID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
mkdir -p "$T/d/reports"; printf '# job\n\n## Report\nExplanation first, verdict last.\n' > "$T/d/AGENTS.md"
echo '{"story": "wazuh-ar changed fw-edge alias BRUTEFORCE_DROP"}' > "$T/d/in.json"
run() { : > "$T/queue"; for a in "$@"; do printf '%b\n@@\n' "$a" >> "$T/queue"; done; rm -f "$T/d/reports/r.md"; (cd "$T/d" && LLM_MODE=local LOCAL_LLM_URL="http://127.0.0.1:$(cat "$T/port")" "$AGENTS_DIR/bin/llm-report" --input in.json --report reports/r.md --task "Judge it." --ok-verdict "Nothing actionable" --verdict-last > "$T/lr.log" 2>&1); }
run '**What happened**\nwazuh-ar changed fw-edge alias BRUTEFORCE_DROP.\n\n**Next step**\nConfirm it was the response automation.\n\nNothing actionable'
expect "a) llm-report: explanation first, last line Nothing actionable -> not flagged" "grep -q 'verdict: Nothing actionable' '$T/lr.log' && ! grep -q flagged '$T/lr.log'"
run '**What happened**\nwazuh-ar changed fw-edge.\n\n**Verdict:** Needs attention: unexpected rule change'
expect "b) llm-report: explanation first, last line Needs attention -> flagged with that reason" "grep -q 'flagged.*Needs attention: unexpected rule change' '$T/lr.log'"
run 'Nothing actionable\n\n**What happened**\nwazuh-ar changed fw-edge.'
expect "c) llm-report: legacy verdict first -> not flagged" "grep -q 'verdict: Nothing actionable' '$T/lr.log'"
run 'Needs attention: odd login\n\n**What happened**\nx'
expect "c2) llm-report: legacy verdict first Needs attention -> flagged" "grep -q 'flagged.*Needs attention: odd login' '$T/lr.log'"
run '**What happened**\nwazuh-ar changed fw-edge.\n\n**Next step**\nCheck it.'
expect "d) llm-report: no verdict anywhere -> still flagged" "grep -q 'flagged.*What happened' '$T/lr.log'"
n=$(grep -rl -- "--verdict-last" "$AGENTS_DIR" | grep -v '/tests/' | grep -v 'llmreport.py' | grep -v __pycache__ | grep -v 'change-window' | grep -v '.bak' | wc -l)
expect "only attack-stories passes --verdict-last" "[ \"$n\" = 1 ] && grep -q -- '--verdict-last' '$AGENTS_DIR/attack-stories/stories.py'"
python3 - "$AGENTS_DIR" <<'PY2'
import sys; sys.path.insert(0, sys.argv[1] + "/lib"); import llmreport as L
txt = "Nothing needs you\n\nAll devices fine.\n\nNothing actionable"
print(("ok " if L.verdict_line(txt) == "Nothing needs you" else "FAIL ") + "without --verdict-last the first line is the verdict, exactly as before")
PY2
python3 - "$AGENTS_DIR" <<'PY'
import sys, datetime as dt
sys.path.insert(0, sys.argv[1] + "/attack-stories"); sys.path.insert(0, sys.argv[1] + "/lib")
from stories import parse_part, needs_attention, assemble
import llmreport as L
def t(name, cond): print(("ok " if cond else "FAIL ") + name)
F = "\n\n---\n_Written by stub_\n"
v, b, f = parse_part("**What happened**\nA\n\n**Next step**\nB\n\nNothing actionable" + F)
t("a) parse_part: last-line Nothing actionable -> not needing attention, verdict not in body", v == "Nothing actionable" and not needs_attention(v) and "Nothing actionable" not in b and b.startswith("**What happened**") and f.startswith("Written by"))
v, b, f = parse_part("**What happened**\nA\n\n- **Needs attention: scan then login**" + F)
t("b) parse_part: last-line Needs attention (bold, list) -> needs attention with reason", v == "Needs attention: scan then login" and needs_attention(v) and "Needs attention" not in b)
v, b, f = parse_part("Nothing actionable\n\n**What happened** x" + F)
t("c) parse_part: legacy verdict first -> unchanged", v == "Nothing actionable" and b == "**What happened** x")
v, b, f = parse_part("**Verdict:** Needs attention: token abuse\n\n**What happened** x" + F)
t("c2) parse_part: legacy bold Verdict: first -> unchanged", v == "Needs attention: token abuse" and needs_attention(v))
v, b, f = parse_part("**What happened**\nA\n\n**Next step**\nB" + F)
t("d) parse_part: missing verdict -> first line, treated as needing attention", v == "What happened" and needs_attention(v))
t("llmreport verdict_line agrees on a/b/c/d", L.verdict_line("**What happened**\nA\n\nNothing actionable", True) == "Nothing actionable" and L.verdict_line("**What happened**\nA\n\n**Needs attention: x**", True) == "Needs attention: x" and L.verdict_line("Nothing actionable\n\nA", True) == "Nothing actionable" and L.verdict_line("What happened\nA", True) == "What happened")
s = {"id": "aaaaaaaaaa", "severity": "medium", "tactics": [], "span": "x", "events": 1, "entities": []}
import stories as S
S.facts_block = lambda s, rows=8: "## aaaaaaaaaa facts"
txt, line, fl = assemble(dt.datetime(2026, 12, 20, 9, 0), [(s, "Nothing actionable", "**What happened**\nA", "Written by stub")])
body = txt.split("## aaaaaaaaaa facts", 1)[1]
t("assembled per-story section: explanation before **Verdict:**", body.index("**What happened**") < body.index("**Verdict:** Nothing actionable") and line == "Nothing actionable")
PY
