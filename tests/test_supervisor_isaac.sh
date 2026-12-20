#!/bin/bash
# supervisor/isaac_cmd.py: the /isaac chat command, offline (fake runner, no shell, no model).
. "$(dirname "$0")/lib.sh"
cat > "$T/t.py" <<'PY'
import sys, json; sys.path.insert(0, sys.argv[1])
import isaac_cmd as c
class R:
    def __init__(s, rc, out): s.returncode = rc; s.stdout = out; s.stderr = ""
calls = []
def fake(rc, **extra):
    def f(cmd, **k):
        calls.append(cmd)
        d = {"verdict": {0: "Ours", 2: "Not ours", 1: "Can't tell"}[rc], "kind": "external", "src": "1.2.3.4", "dst": "4.2.2.2",
             "port": None, "time": "t", "evidence": ["e1"], "auto_ack": False}
        d.update(extra)
        return R(rc, json.dumps(d))
    return f
AG = {"attack-stories", "wazuh-triage"}
assert c.command("hello", "/a") is None
assert c.command("/isaac", "/a")[1] == "isaac usage"
assert "Not an IP" in c.command("/isaac 1.2.3.4 x;rm", "/a")[0]
assert "Unknown option" in c.command("/isaac 1.2.3.4 4.2.2.2 foo=1", "/a")[0]
assert "ISO" in c.command("/isaac 1.2.3.4 4.2.2.2 time=bogus", "/a")[0]
assert "port" in c.command("/isaac 1.2.3.4 4.2.2.2 port=99999", "/a")[0]
assert c.parse("1.2.3.4 4.2.2.2 ack=nope:x", AG)[1].startswith("ack= agent")
assert c.parse("1.2.3.4 4.2.2.2 ack=wazuh-triage", AG)[1].startswith("ack= needs")
assert c.parse("1.2.3.4 4.2.2.2 ack=wazuh-triage:a;b", AG)[1].startswith("ack= needs")
a, e = c.parse("1.2.3.4 4.2.2.2 ack=wazuh-triage:5763|* port=443", AG)
assert e is None and a[-3:] == ["--ack", "wazuh-triage", "5763|*"], a
r = c.command("/isaac 1.2.3.4 4.2.2.2 --port 443", "/a", runner=fake(1))
assert r[0].startswith("**Can't tell**") and "Next steps" in r[0] and "time=" in r[0], r
ic = [x for x in calls if x[1].endswith("isaac.py")][-1]
assert "--propose" in ic and "--json" in ic and "--ack" not in ic, ic
r = c.command("/isaac 1.2.3.4 4.2.2.2", "/a", runner=fake(2, proposal="/a/isaac/proposals/x.md"))
assert "Not ours" in r[0] and "proposals/x.md" in r[0] and "needs your approval" in r[0], r
r = c.command("/isaac 1.2.3.4 4.2.2.2", "/a", runner=fake(0, auto_ack=True))
assert "resend with `ack=" in r[0], r
r = c.steps({"verdict": "Ours", "acked": True}, True)
assert "Acknowledged as handled" in r[0]
r = c.steps({"verdict": "Not ours", "npm": {"ok_responses": 3, "first": {"t": "x", "path": "/p"}}}, True)
assert any("3 successful" in x for x in r) and any("Not acknowledged" in x for x in r), r
r = c.command("/isaac 1.2.3.4 4.2.2.2", "/a", runner=lambda *a, **k: R(3, "boom"))
assert "failed" in r[0]
l = [x for x in calls if x[0].endswith("llm-report")][-1]
assert "--backup-rotate" in l and "--check-facts" in l and "--no-escalate-on-flag" in l, l
assert "No model assessment" in c.command("/isaac 1.2.3.4 4.2.2.2", "/a", runner=fake(1))[0]
print("ok")
PY
expect "/isaac command parses and validates, acks only when named, proposes, and asks the models in order" "[ \"\$(python3 -I \"\$T/t.py\" \"\$AGENTS_DIR/supervisor\" 2>&1 | tail -n1)\" = ok ]"
expect "server.py routes /isaac to isaac_cmd before the model" "grep -q \"isaac_cmd.command(message\" \"\$AGENTS_DIR/supervisor/server.py\""
