#!/bin/bash
# The HCMS /isaac button (lab-automation-plan 0035), offline: a fake HCMS (pending, triage, triage-approve) and a fake ssh runner.
# An intact backup is approved by code, bound to the triage hash, even when triage flags a security change or nothing explains it;
# a corrupt backup, a check that could not run, a first-time baseline, a backup that is not the candidate or a changed hash is not.
. "$(dirname "$0")/lib.sh"; export T
python3 - "$T" >/dev/null 2>&1 <<'PY' &
import http.server, json, os, socketserver, sys
T = sys.argv[1]
SEC = [{"path": "etc/shadow", "category": "security", "change": "changed", "note": "password hashes",
        "examples": {"security": ["+ root:NEWHASH", "- root:OLDHASH"]}}, {"path": "etc/motd", "category": "config", "change": "changed"}]
CFG = [{"path": "etc/motd", "category": "config", "change": "changed"}]
DEVS = {  # name: (verdict, files, first_baseline, post status)
    "dc01": ("needs_admin", SEC, False, 200), "pve": ("agent_approvable", CFG, False, 200), "bad": ("needs_admin", SEC, False, 200),
    "new": ("needs_admin", SEC, True, 200), "race": ("needs_admin", SEC, False, 409), "notri": ("needs_admin", SEC, False, 200),
    "expl": ("needs_admin", SEC, False, 200), "far": ("needs_admin", SEC, False, 200)}
TRI = dict(DEVS, base=("agent_approvable", [], False, 200))
def V(version, good=True, sec=0, base=False, intact=True):
    return {"backup_id": "b-v%d" % version, "version": version, "baseline": base, "approved": base, "intact": intact,
            "security_total": sec, "good": intact and sec == 0, "triage_verdict": "agent_approvable" if sec == 0 else "needs_admin"}
HIST = {  # device: (baseline version, versions newest first, truncated); the first entry is the scanned backup
    "dc01": (1, [V(5, sec=1), V(4, sec=1), V(3), V(2, sec=2), V(1, base=True)], False),
    "pve": (1, [V(2), V(1, base=True)], False),
    "base": (1, [V(1, base=True)], False),
    "bad": (1, [V(3, intact=False), V(2), V(1, base=True)], False),
    "race": (1, [V(4, sec=1), V(3, sec=1), V(1, base=True)], False),
    "new": (None, [V(1, sec=1)], False),
    "far": (1, [V(40, sec=1), V(39, sec=1)], True)}
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, obj, code=200):
        self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(obj).encode())
    def do_GET(self):
        if self.path == "/api/baselines/pending":
            return self.reply([{"device_name": n, "candidate_backup_id": "b-" + n, "candidate_version": 2, "baseline_version": None if v[2] else 1,
                                "baseline_backup_id": None if v[2] else "old-" + n, "first_baseline": v[2]} for n, v in DEVS.items()])
        if "/backup-history" in self.path:
            n = self.path.split("/")[3][4:]
            if n not in HIST: return self.reply({}, 500)
            b, vers, cut = HIST[n]
            return self.reply({"device_id": "dev-" + n, "baseline_version": b, "versions": [dict(v, backup_id="b-" + n if i == 0 else v["backup_id"]) for i, v in enumerate(vers)], "truncated": cut})
        n = self.path.split("/")[3][2:]
        if n == "notri": return self.reply({}, 500)
        v = TRI[n]
        ver = HIST[n][1][0]["version"] if n in HIST else 2
        self.reply({"verdict": v[0], "reason": "security files changed" if v[0] != "agent_approvable" else "config only", "triage_hash": "h-" + n,
                    "files": v[1], "counts": {"security": 1}, "version": ver, "baseline_version": None if v[2] else 1, "device_id": "dev-" + n})
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        open(os.path.join(T, "post.log"), "a").write(self.path + " " + self.headers["Authorization"] + " " + body + "\n")
        self.reply({}, DEVS[self.path.split("/")[3][2:]][3])
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H)
open(os.path.join(T, "port"), "w").write(str(s.server_address[1])); s.serve_forever()
PY
KUMA_PID=$!; for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
mkdir -p "$T/home"; echo override-tok > "$T/home/token"
echo "HCMS_URL=http://127.0.0.1:$(cat "$T/port")" > "$AGENT_ENV"
printf 'start\tend\twho\thosts\twhat\tref\n2026-12-19 05:50\t2026-12-19 06:30\tlabadmin\texpl\tchanged the shadow file on purpose\tcw 1\n' > "$T/cw.tsv"
echo "{\"agents\": {}}" > "$T/agents.json"
python3 -c "import json,sys;c=json.load(open(sys.argv[1]));c['hcms_ssh']['host']='ct120.test';json.dump(c,open(sys.argv[2],'w'))" "$AGENTS_DIR/isaac/config.json" "$T/icfg.json"
cat > "$T/t.py" <<'PY'
import sys, json, os
A, T = sys.argv[1], os.environ["T"]
sys.path.insert(0, A + "/isaac")
os.environ.update(ISAAC_CHANGE_WINDOW=T + "/cw.tsv", ISAAC_AGENTS=T + "/agents.json", ISAAC_CONFIG=T + "/icfg.json", HCMS_OVERRIDE_TOKEN_FILE=T + "/home/token",
                  ISAAC_BUTTON_LOG=T + "/approvals.jsonl", ISAAC_BUTTON_TEXT_LOG=T + "/button.log", ISAAC_NO_LLM="1")
import backup as b
class R:
    def __init__(s, rc, out): s.returncode = rc; s.stdout = out; s.stderr = ""
def good(dev): return {"device": dev, "backup_id": "b-" + dev, "taken_at": "2026-12-19T06:00:00-06:00", "hash_ok": True, "archive_readable": True,
                       "files_expected": 2, "files_found": 2, "missing": [], "unexpected": [], "ok": True, "notes": []}
def runner(dev, ver=None, rc=0, rows=None, down=False):
    def f(cmd, **k):
        if down: return R(255, "")
        r = cmd[-1]
        if r.startswith("verify-backup"): return R(rc, json.dumps(ver or good(dev)))
        if r.startswith("audit-events"): return R(0, json.dumps({"device": dev, "events": rows or []}))
        return R(1, "")
    return f
posts = lambda: open(T + "/post.log").read().splitlines() if os.path.exists(T + "/post.log") else []
def go(dev, bid=None, who="labadmin", **kw):
    bl = b.baselines_client(); bl.published = []; bl._publish = lambda d: bl.published.append(d)
    if os.path.exists(T + "/post.log"): os.remove(T + "/post.log")
    return b.scan_and_approve(dev, bid or "b-" + dev, who, bl, run=runner(dev, **kw), now=None), bl
def check(name, cond): print(("ok " if cond else "FAIL ") + name)

r, bl = go("dc01")
p = posts()
check("intact + security change + no reason: approved by code with override, bound to the triage hash",
      r["approval"]["approved"] and len(p) == 1 and '"expected_triage_hash": "h-dc01"' in p[0] and '"override": true' in p[0]
      and "Bearer override-tok" in p[0] and p[0].startswith("/api/backups/b-dc01/baseline/triage-approve") and r["approval"]["triage_hash"] == "h-dc01")
check("the report says what the security change was and that no reason is recorded",
      any("etc/shadow" in x and "password hashes" in x for x in r["summary"]) and any("no reason is recorded" in x for x in r["summary"])
      and r["triage"]["security"][0]["examples"]["security"][0] == "+ root:NEWHASH")
check("the approval reason names the button, the hash and the missing reason", "isaac button: labadmin" in p[0] and "no reason recorded" in p[0] and "hash h-dc01" in p[0])
check("the token is never in the report or the log", "override-tok" not in json.dumps(r) and "override-tok" not in open(T + "/approvals.jsonl").read())
check("the report is logged with the hash", json.loads(open(T + "/approvals.jsonl").readline())["approval"]["triage_hash"] == "h-dc01")
check("the report includes a plain-English narrative fallback", isinstance(r.get("narrative"), str) and "etc/shadow" in r["narrative"])
r_llm, _ = go("pve"); r_llm = b.scan_and_approve("pve", "b-pve", "labadmin", b.baselines_client(), run=runner("pve"), llm_fn=lambda s, u: "Noticed etc/motd changed; looks routine.")
check("narrate uses llm_fn output when provided", r_llm.get("narrative") == "Noticed etc/motd changed; looks routine.")
check("the approvals tile is updated", bl.published == [{"dc01": ("approved", "approved by the admin with the HCMS /isaac button")}])
r, _ = go("expl")
check("a change-window row explains it and the report says so", r["approval"]["approved"] and r["verdict"] == "Ours"
      and any("changed the shadow file" in x for x in r["summary"]) and "explained: change window" in posts()[0])
r, _ = go("pve")
check("an agent_approvable diff is approved without override", r["approval"]["approved"] and '"override": false' in posts()[0]
      and any("none flagged" in x for x in r["summary"]))
bad = dict(good("bad"), hash_ok=False, ok=False)
r, _ = go("bad", ver=bad, rc=2)
check("a backup that fails its integrity check is never approved", not r["approval"]["approved"] and r["verdict"] == "Not ours" and not posts()
      and r["approval"]["status"] == "refused_integrity")
for name, ver in (("archive unreadable", dict(good("bad"), archive_readable=False, ok=False)), ("missing files", dict(good("bad"), missing=["x"], ok=False)),
                  ("ok flag false", dict(good("bad"), ok=False)), ("hash unknown", {k: v for k, v in good("bad").items() if k != "hash_ok"})):
    r, _ = go("bad", ver=ver, rc=2)
    check("not approved: " + name, not r["approval"]["approved"] and not posts())
r, _ = go("dc01", down=True)
check("a check that cannot run is never approved", not r["approval"]["approved"] and not posts() and "could not run" in r["approval"]["text"])
r, _ = go("new")
check("a first-time baseline is never approved by the button", r["approval"]["status"] == "needs_admin" and not posts())
r, _ = go("dc01", bid="b-older")
check("only the pending candidate can be approved", r["approval"]["status"] == "not_candidate" and not posts())
r, _ = go("race")
check("HCMS refusing (the diff changed) leaves it unapproved and says so", not r["approval"]["approved"] and r["approval"]["status"] == "refused_hcms"
      and "HTTP 409" in r["approval"]["text"])
r, _ = go("notri")
check("an unreadable triage is never approved", not r["approval"]["approved"] and r["approval"]["status"] == "refused_triage")
r, _ = go("nosuch")
check("no pending baseline: nothing to approve", r["approval"]["status"] == "nothing_to_approve" and not posts())
check("the no-pending text names the backup that was scanned", "Scanned backup b-nosuch" in r["approval"]["text"])
# the version verdict (0037) leads the report: good, still good, or not good and how far back the newest good version is
def first(dev, **kw):
    r, _ = go(dev, **kw)
    return r["summary"][0], r
line, r = first("pve")
check("a clean, intact version is GOOD vs the baseline", line.startswith("Version verdict: GOOD.") and "baseline v1" in line and r["version_verdict"] == line)
line, r = first("base")
check("the approved baseline that is still intact is STILL GOOD", line.startswith("Version verdict: STILL GOOD.") and "approved baseline" in line and r["approval"]["status"] == "nothing_to_approve")
line, r = first("dc01")
check("a version with a security change is NOT GOOD, and the newest good version is named with how far back it is",
      line.startswith("Version verdict: NOT GOOD.") and "security-relevant" in line and "v3" in line and "2 versions back" in line and "go back to v3" in line and "b-v3" in line)
check("the verdict is the first line of the summary, and an approval of the pending candidate is unchanged", r["summary"][0] == line and r["approval"]["approved"])
line, _ = first("bad", ver=dict(good("bad"), hash_ok=False, ok=False), rc=2)
check("a version that fails its integrity check is NOT GOOD and points to the newest good one", line.startswith("Version verdict: NOT GOOD.") and "integrity" in line and "v2" in line and "1 version back" in line)
line, _ = first("race")
check("when only the baseline is good it is named as the place to go back to", "approved baseline v1" in line and "3 versions back" in line and "None between is good" in line)
line, _ = first("expl")
check("history that cannot be read is said, not guessed", "NOT GOOD" in line and "history could not be read" in line)
line, _ = first("far")
check("a cut-short walk says older versions were not checked", "No good version found" in line and "cut short" in line)
line, r = first("new")
check("before the first baseline nothing is good, and the button still does not approve", "NOT GOOD" in line and "no approved baseline" in line and r["approval"]["status"] == "needs_admin")
line, _ = first("dc01", down=True)
check("a check that could not run is NOT GOOD, not a pass", "NOT GOOD" in line and "could not run" in line)
line, _ = first("dc01", bid="b-older")
check("an older version that is not the candidate gets a verdict and is still never approved", line.startswith("Version verdict:") and not posts())
# the audit report shape HCMS prints, and the button's own approvals explain nothing
import datetime as dt
t = dt.datetime(2026, 12, 19, 12, 0, tzinfo=dt.timezone.utc)
rows = [{"created_at": "2026-12-19T11:00:00Z", "actor": "agent:claude", "action": "baseline.override_approved", "detail": {"reason": "isaac button: labadmin pressed"}},
        {"created_at": "2026-12-19T11:30:00Z", "actor": "labadmin", "action": "baseline.approved", "detail": {}}]
check("the button's own earlier approval is not a reason", [x for x in b.audit_reasons(rows, t)] == ["HCMS audit log: labadmin baseline.approved at 2026-12-19T11:30+00:00"])
check("audit-events prints a report with events: it is read", b.audit({"host": "x", "key": "k", "known_hosts": "k", "user": "u"}, "d", "2026-12-19T00:00:00Z", runner("d", rows=rows)) == rows)
check("a bad request is refused", b.main(["dc01", "--approve", "--json"]) == 3 and b.main(["dc01", "--backup", "b1", "--approve", "--by", "x;y"]) == 3)
PY
expect "isaac button: scan, then code approves an intact backup bound to the triage hash" "python3 -I \"\$T/t.py\" \"\$AGENTS_DIR\" > \"\$T/out\" 2>&1; cat \"\$T/out\"; ! grep -q '^FAIL\|Traceback' \"\$T/out\""
# the forced command: one request shape, nothing else
mkdir -p "$T/s2"; printf '#!/bin/bash\necho "python3 $*"\n' > "$T/s2/python3"; chmod +x "$T/s2/python3"
fc() { SSH_ORIGINAL_COMMAND="$1" PATH="$T/s2:$PATH" bash "$AGENTS_DIR/bin/isaac-button"; }
expect "forced command: a valid request runs backup.py --approve with the parsed arguments" "fc 'button dc01 b-12:x labadmin' | grep -q 'backup.py dc01 --backup b-12:x --approve --by labadmin --json'"
for bad in "" "button dc01" "button dc01 b1 labadmin extra" "button dc01;id b1 labadmin" "button .. b1 labadmin" "scan dc01 b1 labadmin" 'button dc01 $(id) labadmin' "button dc01 b1 te gan"; do
    expect "forced command rejects: ${bad:-empty}" "! fc \"\$bad\" | grep -q 'backup.py' && ! fc \"\$bad\" >/dev/null 2>&1"
done
# the daily digest shows the presses that need a second look
now=$(date +%Y-%m-%dT%H:%M:%S); old=$(date -d '3 days ago' +%Y-%m-%dT%H:%M:%S)
printf '{"at":"%s","device":"dc01","by":"labadmin","approval":{"status":"approved"},"security":["etc/shadow"],"reasons":[]}\n{"at":"%s","device":"old","by":"labadmin","approval":{"status":"approved"},"security":[],"reasons":[]}\n' "$now" "$old" > "$T/digest.jsonl"
expect "digest collector: a recent approval over a security change with no reason is listed, an old press is not" \
  "out=\$(ISAAC_BUTTON_LOG=\"\$T/digest.jsonl\" bash \"\$AGENTS_DIR/daily-digest/collect-isaac-button.sh\"); echo \"\$out\" | grep -q 'dc01 by labadmin: approved | security change: etc/shadow | reason: no reason recorded' && ! echo \"\$out\" | grep -q ' old by'"
