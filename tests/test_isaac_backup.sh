#!/bin/bash
# isaac/backup.py and the /isaac backup chat command, offline (fake ssh runner, fixtures only).
. "$(dirname "$0")/lib.sh"
printf 'start\tend\twho\thosts\twhat\tref\n2026-12-18 05:50\t2026-12-18 06:30\tclaude\trb5009 router\tdeploy fix\tx 1\n' > "$T/cw.tsv"
python3 -c "import json,sys;c=json.load(open(sys.argv[1]));c['hcms_ssh']['host']='ct120.test';json.dump(c,open(sys.argv[2],'w'))" "$AGENTS_DIR/isaac/config.json" "$T/icfg.json"
cat > "$T/t.py" <<'PY'
import sys, json, os
sys.path.insert(0, sys.argv[1] + "/isaac"); sys.path.insert(0, sys.argv[1] + "/supervisor")
os.environ["ISAAC_CHANGE_WINDOW"] = sys.argv[2]
os.environ["ISAAC_CONFIG"] = sys.argv[3]
import backup as b, isaac_cmd as c
class R:
    def __init__(s, rc, out): s.returncode = rc; s.stdout = out; s.stderr = ""
LATE = {"taken_at": "2026-12-18T14:07:00-06:00"}
GOOD = {"device": "rb5009", "backup_id": "b1", "taken_at": "2026-12-18T06:00:00-06:00", "hash_ok": True, "archive_readable": True,
        "files_expected": 2, "files_found": 2, "missing": [], "unexpected": [], "ok": True, "notes": []}
def runner(ver=GOOD, rc=0, rows=None):
    def f(cmd, **k):
        r = cmd[-1]
        if r.startswith("verify-backup"):
            return R(rc, json.dumps(ver))
        if r.startswith("audit-events"):
            return R(0 if rows is not None else 1, json.dumps(rows or []))
        return R(1, "")
    return f
j = lambda dev, **kw: b.judge(dev, run=runner(**kw))
assert j("rb5009")["verdict"] == "Ours", j("rb5009")                       # change window names the device
assert j("ag01", ver=dict(GOOD, **LATE))["verdict"] == "Can't tell"                                # intact but unexplained
assert j("ag01", ver=dict(GOOD, **LATE), rows=[{"created_at": "2026-12-18T11:00:00Z", "actor": "worker", "action": "backup.completed"}])["verdict"] == "Can't tell"
r = j("ag01", ver=dict(GOOD, **LATE), rows=[{"created_at": "2026-12-18T19:30:00Z", "actor": "labadmin", "action": "baseline.approved"}])
assert r["verdict"] == "Ours" and any("HCMS audit log: labadmin" in e for e in r["evidence"]), r
bad = dict(GOOD, hash_ok=False, ok=False)
assert j("rb5009", ver=bad, rc=2)["verdict"] == "Not ours"                 # integrity failure beats a change window
assert j("rb5009", ver=dict(GOOD, ok=False, missing=["x"]), rc=2)["verdict"] == "Not ours"
r = b.judge("rb5009", run=lambda *a, **k: R(255, ""))
assert r["verdict"] == "Can't tell" and "integrity not checked" in r["evidence"][0], r   # no ssh = never "intact"
assert b.main(["bad;dev"]) == 3
def cmd(msg, **kw):
    calls = []
    def f(cmd, **k):
        calls.append(cmd)
        if cmd[1].endswith("backup.py"):
            return R(2, json.dumps({"verdict": "Not ours", "kind": "backup", "device": cmd[2], "backup_id": "b1", "time": "t",
                                    "evidence": ["integrity FAILED"], "integrity": {"ok": False}}))
        return R(1, "")
    return c.command(msg, "/a", runner=f), calls
(r, log), calls = cmd("/isaac backup rb5009 run=b1")
assert r.startswith("**Not ours**") and "Do not restore" in r and "No model assessment" in r, r
assert calls[0][2:] == ["rb5009", "--backup", "b1", "--json"], calls[0]
assert cmd("/isaac backup")[0][1] == "isaac usage" and cmd("/isaac backup x;y")[0][1] == "isaac usage"
assert cmd("/isaac backup rb5009 foo=1")[0][1] == "isaac usage"
print("ok")
PY
expect "isaac backup: attribution, integrity beats change window, no ssh is never intact, chat command" "[ \"\$(python3 -I \"\$T/t.py\" \"\$AGENTS_DIR\" \"\$T/cw.tsv\" \"\$T/icfg.json\" 2>&1 | tail -n1)\" = ok ]"
