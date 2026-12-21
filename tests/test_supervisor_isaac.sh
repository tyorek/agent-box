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

cat > "$T/t_conv.py" <<'PY'
import sys, json, os, tempfile
sys.path.insert(0, sys.argv[1])
import isaac_cmd as c

root = tempfile.mkdtemp(prefix="isaac-conv-")
os.makedirs(os.path.join(root, "attack-stories"), exist_ok=True)
os.makedirs(os.path.join(root, "anomaly-engine"), exist_ok=True)
os.makedirs(os.path.join(root, "state"), exist_ok=True)
os.makedirs(os.path.join(root, "lib"), exist_ok=True)
# symlink real lib/agentlib.py into temp agents_dir
os.symlink(os.path.join(os.path.dirname(sys.argv[1]), "lib", "agentlib.py"), os.path.join(root, "lib", "agentlib.py"))
with open(os.path.join(root, "agents.json"), "w") as f:
    json.dump({"agents": {}}, f)
with open(os.path.join(root, "attack-stories", "stories.jsonl"), "w") as f:
    f.write(json.dumps({"id": "a1b2c3d4e5", "severity": "high", "span": "Dec 20 03:25-03:26 CST", "entities": ["192.168.99.3", "ct107"], "events": 4, "all_blocked": False, "updated": "2026-12-20T03:26:00-06:00", "timeline": [{"time_cst": "03:25", "rule": "sshd", "detail": "SSO deploy"}]}) + "\n")
with open(os.path.join(root, "state", "change-window.tsv"), "w") as f:
    f.write("start\tend\twho\thosts\twhat\tref\n2026-12-20 03:25\t2026-12-20 03:26\tGrok\tct107\tSupervisor SSO deploy\tnpm-sso\n")
with open(os.path.join(root, "anomaly-engine", "findings.jsonl"), "w") as f:
    f.write(json.dumps({"time": "2026-12-20T03:25:10-06:00", "severity": "high", "actor": "192.168.99.3", "dst": "192.168.99.12", "kind": "ssh_burst", "summary": "deploy ssh"}) + "\n")

# 1. Related=true with verified story_id -> auto-acks and strips JSON fence
seen_prompt = []
def llm_related(sys_p, usr_p):
    seen_prompt.append(usr_p)
    return 'That is ours — story a1b2c3d4e5 matches the 03:25 SSO deploy on ct107.\n\n```isaac-action\n{"story_ids": ["a1b2c3d4e5"], "related": true, "reason": "03:25 Supervisor SSO deploy"}\n```'

rep, log = c.command("/isaac is this us or related to our maintenance?", root, history=[("what is this alert?", "story a1b2c3d4e5 on ct107")], llm_fn=llm_related)
assert "isaac-action" not in rep and "story_ids" not in rep, rep
assert "Acknowledged `attack-stories:a1b2c3d4e5` as handled" in rep, rep
assert "acked=a1b2c3d4e5" in log, log
assert "Supervisor SSO deploy" in seen_prompt[0] and "what is this alert?" in seen_prompt[0], seen_prompt[0]
acks = json.load(open(os.path.join(root, "state", "acks.json")))
assert acks["attack-stories:a1b2c3d4e5"]["status"] == "handled" and acks["attack-stories:a1b2c3d4e5"]["by"] == "isaac", acks

# 2. Already handled story -> notes already handled, does not fail
rep2, log2 = c.command("/isaac was a1b2c3d4e5 our maintenance?", root, llm_fn=llm_related)
assert "already marked handled" in rep2 and "acked=" not in log2, (rep2, log2)

# 3. Fabricated / nonexistent story_id -> NEVER acked
def llm_fake_id(sys_p, usr_p):
    return 'Looks like ours.\n```isaac-action\n{"story_id": "deadbeef99", "related": true, "reason": "made up"}\n```'
rep3, log3 = c.command("/isaac check deadbeef99", root, llm_fn=llm_fake_id)
assert "Acknowledged" not in rep3 and "unverified=deadbeef99" in log3, (rep3, log3)
acks3 = json.load(open(os.path.join(root, "state", "acks.json")))
assert "attack-stories:deadbeef99" not in acks3, acks3

# 4. Related=false -> NOT acked
def llm_not_ours(sys_p, usr_p):
    return 'Not ours — external scan with no change window.\n```isaac-action\n{"story_ids": ["a1b2c3d4e5"], "related": false, "reason": ""}\n```'
with open(os.path.join(root, "attack-stories", "stories.jsonl"), "a") as f:
    f.write(json.dumps({"id": "9988776655", "severity": "high", "span": "Dec 20 04:00 CST", "entities": ["203.0.113.30"], "events": 12, "updated": "2026-12-20T04:00:00-06:00"}) + "\n")
rep4, log4 = c.command("/isaac is 9988776655 us?", root, llm_fn=lambda s, u: 'Not ours.\n```isaac-action\n{"story_ids": ["9988776655"], "related": false, "reason": ""}\n```')
assert "Acknowledged" not in rep4 and "isaac-action" not in rep4, rep4
acks4 = json.load(open(os.path.join(root, "state", "acks.json")))
assert "attack-stories:9988776655" not in acks4, acks4

print("ok")
PY
expect "/isaac conversational mode builds context, strips JSON, auto-acks verified related stories, refuses fabricated IDs, and skips unrelated" "[ "$(python3 -I "$T/t_conv.py" "$AGENTS_DIR/supervisor" 2>&1 | tail -n1)" = ok ]"
