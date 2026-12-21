#!/bin/bash
# tests/test_ana.sh -- /ana RCA + solutions (lab-automation-plan 0039): collector redaction and size cap,
# --pack-only, ana.py against a mock llama-server, supervisor /ana and /help routing, /isaac governance framing.
. "$(dirname "$0")/lib.sh"
A="$AGENTS_DIR"

# fixture evidence
mkdir -p "$A/state" "$A/attack-stories/logs" "$A/osint-digest/logs"
NOW=$(date '+%Y-%m-%dT%H:%M:%S-06:00')
printf 'start\tend\twho\thosts\twhat\tref\n' > "$A/state/change-window.tsv"
printf '%s\t%s\tTim\tCT 107 agents\tfix lib/llmreport.py reasoning_effort medium rejected 400 by Qwen4\tattack-stories llm-report 400\n' "$(date '+%Y-%m-%d %H:%M')" "$(date '+%H:%M')" >> "$A/state/change-window.tsv"
{
  echo "$NOW: [llm-report] stories-x.md: local model failed: HTTP Error 400: Bad Request; LLM_MODE=local, not escalating, no report"
  echo "$NOW: login failed password=hunter2secret token: abcdef123456 Authorization: Bearer zyxwvutsrq987"
  echo "$NOW: events=10 stories=2"
} > "$A/attack-stories/logs/cron.log"
echo "$NOW: [osint] reasoning pass failed (local model failed: HTTP Error 400: Bad Request)" > "$A/osint-digest/logs/cron.log"
for i in $(seq 1 400); do echo "$NOW: [llm-report] bulk-$i failed: HTTP Error 400: Bad Request filler filler filler filler filler filler filler"; done >> "$A/attack-stories/logs/cron.log"

python3 "$A/ana/collector.py" "why did attack-stories fail to judge local reports" --agents-dir "$A" > "$T/pack" 2>&1
expect "collector cites the attack-stories 400 failure" "grep -q 'attack-stories/logs/cron.log.*400' '$T/pack'"
expect "collector includes the change-window fix row" "grep -q 'reasoning_effort medium' '$T/pack'"
expect "collector redacts password/token/bearer values" "! grep -q -e hunter2secret -e abcdef123456 -e zyxwvutsrq987 '$T/pack'"
expect "collector marks redactions" "grep -q REDACTED '$T/pack'"
expect "collector caps the pack at 7500 chars" "[ \$(wc -c < '$T/pack') -le 7501 ]"
ANA_PACK_CHARS=3000 python3 "$A/ana/collector.py" "why did attack-stories fail" --agents-dir "$A" > "$T/pack2"
expect "collector honours a smaller cap" "[ \$(wc -c < '$T/pack2') -le 3001 ] && [ \$(wc -c < '$T/pack2') -gt 200 ]"
AGENTS_DIR="$A" python3 "$A/ana/ana.py" "why did attack-stories fail" --pack-only > "$T/po"
expect "--pack-only prints the pack without calling the model" "grep -q '^# /ana evidence pack' '$T/po'"

# mock llama-server
cat > "$T/mock.py" <<'PY'
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        open(sys.argv[2], "w").write(json.dumps(body))
        txt = ("**Timeline & Dependency Chain**\n- 400 at 08:17 [attack-stories/logs/cron.log]\n\n"
               "**Root Cause (Single Point of Failure)**\nreasoning_effort medium\n\n**Proposed Solution**\nfix\n\n"
               "**Verdict:** reasoning_effort medium caused the 400; fixed in llmreport.py.")
        out = json.dumps({"choices": [{"message": {"content": txt}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H); open(sys.argv[1], "w").write(str(s.server_address[1])); s.serve_forever()
PY
python3 "$T/mock.py" "$T/mock.port" "$T/mock.req" >/dev/null 2>&1 &
MOCK_PID=$!; for _ in $(seq 50); do [ -s "$T/mock.port" ] && break; sleep 0.1; done
URL="http://127.0.0.1:$(cat "$T/mock.port")"
AGENTS_DIR="$A" LOCAL_LLM_URL="$URL" python3 "$A/ana/ana.py" "why did attack-stories fail" --json > "$T/j" 2>"$T/err"
cat > "$T/chk_json.py" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert "Verdict:" in r["report"] and r["pack_chars"] > 100, r
PY
cat > "$T/chk_req.py" <<'PY'
import json, sys
b = json.load(open(sys.argv[1]))
assert b["reasoning_effort"] == "none" and b["temperature"] == 0.2 and b["max_tokens"] == 1600 and b.get("chat_template_kwargs") == {"enable_thinking": False}, b
assert "Solutions Provider" in b["messages"][0]["content"] and "evidence pack" in b["messages"][1]["content"]
PY
expect "ana.py --json returns the Qwen4 report" "python3 '$T/chk_json.py' '$T/j'"
expect "ana.py sends reasoning_effort none, temperature 0.2, thinking off, max_tokens 1600 and the /ana system prompt" "python3 '$T/chk_req.py' '$T/mock.req'"
AGENTS_DIR="$A" LOCAL_LLM_URL="$URL" python3 "$A/ana/ana.py" "why did attack-stories fail" > "$T/txt" 2>/dev/null
expect "ana.py text output ends with the verdict line" "grep -v '^$' '$T/txt' | tail -n1 | grep -q 'Verdict:'"
expect "ana.py without a question prints usage" "python3 '$A/ana/ana.py' | grep -q Usage"
kill $MOCK_PID 2>/dev/null

# supervisor routing
cat > "$T/sup.py" <<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
import ana_cmd as c
class R:
    def __init__(s, rc, out, err=""): s.returncode, s.stdout, s.stderr = rc, out, err
calls = []
def ok(cmd, **k):
    calls.append(cmd)
    return R(0, json.dumps({"report": "**Timeline**\nx\n**Verdict:** y", "pack_chars": 9000, "llm_seconds": 40}))
assert c.command("hello", "/a") is None
assert c.command("/isaac x", "/a") is None
h = c.command("/help", "/a")
assert "/ana" in h[0] and "/isaac" in h[0] and "governance" in h[0], h
assert c.command("/ana", "/a")[1] == "ana usage"
assert "host=" in c.command("/ana why down host=bad;rm", "/a")[0]
assert "hours=" in c.command("/ana why down hours=abc", "/a")[0]
r = c.command("/ana why did attack-stories fail host=agents hours=6", "/a", runner=ok)
assert r[1] == "ana ok" and "Verdict:" in r[0] and "read-only" in r[0], r
a = calls[-1]
assert a[2] == "why did attack-stories fail" and a[-4:] == ["--host", "agents", "--hours", "6.0"] and "--json" in a, a
r = c.command("/ana why", "/a", runner=lambda *x, **k: R(1, "", "could not get an answer"))
assert r[1] == "ana exit 1" and "failed" in r[0], r
print("ok")
PY
expect "supervisor ana_cmd routes /ana and /help, validates host=/hours=, reports failures" "[ \"\$(python3 -I '$T/sup.py' '$A/supervisor' 2>&1 | tail -n1)\" = ok ]"
cat > "$T/chk_srv.py" <<'PY'
import sys
s = open(sys.argv[1]).read()
assert "\nimport ana_cmd" in s
assert 0 < s.find("ana_cmd.command(message") < s.find("isaac_cmd.command(message")
PY
expect "server.py imports ana_cmd and routes /ana and /help before /isaac" "python3 '$T/chk_srv.py' '$A/supervisor/server.py'"
expect "/isaac prompt is framed as cybersecurity governance and defers RCA to /ana" "grep -q 'cybersecurity governance and defense analyst' '$A/supervisor/isaac_cmd.py' && grep -q 'belongs to /ana' '$A/supervisor/isaac_cmd.py'"
expect "/isaac backup narrative is framed as governance" "grep -q 'cybersecurity governance analyst' '$A/isaac/backup.py'"
for t in test_supervisor_isaac.sh test_isaac.sh test_isaac_backup.sh test_isaac_button.sh; do
  bash "$(dirname "$0")/$t" "$1" > "$T/$t.out" 2>&1; rc=$?
  expect "/isaac tests still pass: $t" "[ $rc -eq 0 ] && ! grep -q '^FAIL' '$T/$t.out'"
done

# --- Phase 2: 4 reversible allowlisted actions, audit log, supervisor /ana actions|run, bin/isaac-button ana verb ---
cat > "$T/t_actions.py" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "ana"))
import actions as act

A = sys.argv[1]
# Ensure a fake agent with run.sh + agents.json + attack-stories/stories.jsonl
os.makedirs(os.path.join(A, "attack-stories"), exist_ok=True)
with open(os.path.join(A, "attack-stories", "stories.jsonl"), "w") as f:
    f.write(json.dumps({"id": "deadbeef01", "severity": "medium"}) + "\n")

class R:
    def __init__(self, rc=0, out="ok", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err

calls = []
def fake_run(cmd, **kw):
    calls.append((cmd, kw.get("shell")))
    assert kw.get("shell") is False
    return R(0, "ran ok")

# 1. rerun-agent happy path + unknown + injection
r = act.execute("rerun-agent", ["attack-stories"], agents_dir=A, actor="test", runner=fake_run)
assert r["ok"] and r["status"] == "ok", r
assert calls[-1][0][0].endswith("attack-stories/run.sh") and calls[-1][1] is False
r = act.execute("rerun-agent", ["no-such-agent"], agents_dir=A, actor="test", runner=fake_run)
assert not r["ok"] and r["status"] == "refused", r
r = act.execute("rerun-agent", ["attack-stories;id"], agents_dir=A, actor="test", runner=fake_run)
assert not r["ok"] and r["status"] == "refused", r

# 2. restart-service happy path (with fake wrapper) + alias + refused service + injection
fake_wrap = os.path.join(A, "ana", "fake-restart-wrapper")
open(fake_wrap, "w").write("#!/bin/sh\nexit 0\n")
os.chmod(fake_wrap, 0o755)
env = dict(os.environ, ANA_RESTART_WRAPPER=fake_wrap)
r = act.execute("restart-service", ["wazuh-agent"], agents_dir=A, actor="test", env=env, runner=fake_run)
assert r["ok"] and r["target"] == "wazuh-agent.service", r
assert calls[-1][0] == ["sudo", "-n", fake_wrap, "wazuh-agent.service"]
r = act.execute("restart-service", ["ssh.service"], agents_dir=A, actor="test", env=env, runner=fake_run)
assert not r["ok"] and r["status"] == "refused" and "the admin's approval" in r["message"], r
r = act.execute("restart-service", ["cron;rm"], agents_dir=A, actor="test", env=env, runner=fake_run)
assert not r["ok"] and r["status"] == "refused", r

# 3. rerun-backup happy path (mock Hcms) + bad device + missing env
class FakeHcms:
    def __init__(self, url): self.url = url
    def login(self, u, p): pass
    def call(self, method, path, body=None):
        if method == "GET" and path == "/api/devices":
            return [{"id": "dev-1", "name": "rb5009"}]
        if method == "POST" and path == "/api/devices/dev-1/backup":
            assert body == {"auto_baseline": False}
            return {"id": "job-9", "status": "succeeded", "result": {"version": 42}}
        raise AssertionError((method, path))

henv = {"HCMS_URL": "http://127.0.0.1:8741", "HCMS_USER": "op", "HCMS_PASSWORD": "pw"}
r = act.execute("rerun-backup", ["rb5009"], agents_dir=A, actor="test", env=henv, hcms_cls=FakeHcms)
assert r["ok"] and r["version"] == 42, r
r = act.execute("rerun-backup", ["../etc"], agents_dir=A, actor="test", env=henv, hcms_cls=FakeHcms)
assert not r["ok"] and r["status"] == "refused", r
r = act.execute("rerun-backup", ["unknown-dev"], agents_dir=A, actor="test", env=henv, hcms_cls=FakeHcms)
assert not r["ok"] and r["status"] == "refused", r

# 4. ack-alarm happy path (verified story) + unverified story + injection
r = act.execute("ack-alarm", ["attack-stories", "deadbeef01", "known maintenance"], agents_dir=A, actor="test", runner=fake_run)
assert r["ok"] and r["status"] == "ok", r
assert calls[-1][0][-4:] == ["set", "attack-stories", "deadbeef01", "handled"] or calls[-1][0][1:5] == ["set", "attack-stories", "deadbeef01", "handled"]
r = act.execute("ack-alarm", ["attack-stories", "0000000000"], agents_dir=A, actor="test", runner=fake_run)
assert not r["ok"] and r["status"] == "refused", r
r = act.execute("ack-alarm", ["attack-stories", "deadbeef01;id"], agents_dir=A, actor="test", runner=fake_run)
assert not r["ok"] and r["status"] == "refused", r

# 5. Out-of-allowlist actions refused
for bad_act in ("reboot", "edit-config", "shell", "firewall-block"):
    r = act.execute(bad_act, ["pve"], agents_dir=A, actor="test", runner=fake_run)
    assert not r["ok"] and r["status"] == "refused" and "the admin's approval" in r["message"], r

# 6. Audit log recorded all attempts
log_lines = [json.loads(l) for l in open(os.path.join(A, "ana", "actions.jsonl")) if l.strip()]
assert len(log_lines) >= 12 and any(x["status"] == "ok" for x in log_lines) and any(x["status"] == "refused" for x in log_lines)
print("ok")
PY
expect "ana/actions.py enforces 4-action allowlist, validates targets, rejects out-of-allowlist, writes actions.jsonl" "python3 -I '$T/t_actions.py' '$A' 2>&1 | tail -n1 | grep -qx ok"

cat > "$T/t_sup_p2.py" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "supervisor"))
import ana_cmd as c
A = sys.argv[1]
r = c.command("/ana actions", A)
assert r and r[1] == "ana actions" and "rerun-agent" in r[0] and "restart-service" in r[0] and "rerun-backup" in r[0] and "ack-alarm" in r[0], r
r = c.command("/ana run reboot pve", A)
assert r and "REFUSED" in r[0] and "the admin's approval" in r[0], r
r = c.command("/ana run --dry-run rerun-agent attack-stories", A)
assert r and "OK" in r[0] and "Dry run" in r[0], r
print("ok")
PY
expect "supervisor /ana actions and /ana run route cleanly and refuse out-of-allowlist" "python3 -I '$T/t_sup_p2.py' '$A' 2>&1 | tail -n1 | grep -qx ok"

mkdir -p "$T/s_btn"; printf '#!/bin/bash\necho "python3 $*"\n' > "$T/s_btn/python3"; chmod +x "$T/s_btn/python3"
fc_ana() { SSH_ORIGINAL_COMMAND="$1" PATH="$T/s_btn:$PATH" bash "$A/bin/isaac-button"; }
expect "forced command bin/isaac-button accepts ana DEVICE HOURS USER" "fc_ana 'ana rb5009 24 labadmin' | grep -q 'ana/ana.py .* --host rb5009 --hours 24 --diagnose-only --no-save --json'"
expect "forced command bin/isaac-button rejects bad ana hours or injection" "! fc_ana 'ana rb5009 999 labadmin' >/dev/null 2>&1 && ! fc_ana 'ana rb5009;id 24 labadmin' >/dev/null 2>&1 && ! fc_ana 'ana .. 24 labadmin' >/dev/null 2>&1"

# scope: /ana collector stays operational; CS governance data (attack-stories stories/reports, anomaly findings, osint reports) is /isaac's
mkdir -p "$A/attack-stories/reports" "$A/anomaly-engine" "$A/osint-digest/reports" "$A/daily-digest/reports"
echo '{"id":"c0ffee0001","severity":"critical","summary":"attack-stories scope marker SCOPEMARK story"}' > "$A/attack-stories/stories.jsonl"
echo '{"anomaly_engine":{"detector":"x","severity":"critical","entity":"rb5009","summary":"anomaly scope marker SCOPEMARK finding","event_time":"'"$NOW"'"}}' > "$A/anomaly-engine/findings.jsonl"
echo "# report SCOPEMARK attack report" > "$A/attack-stories/reports/stories-scope.md"
echo "# report SCOPEMARK osint report" > "$A/osint-digest/reports/2026-scope.md"
mkdir -p "$A/attack-stories/logs" "$A/daily-digest/reports"; echo "# Daily digest SCOPEMARK operational digest: attack-stories failed job" > "$A/daily-digest/reports/digest-scope.md"
python3 "$A/ana/collector.py" "why did attack-stories fail SCOPEMARK rb5009" --agents-dir "$A" > "$T/scope"
expect "collector excludes attack-stories stories/reports, anomaly findings and osint reports" "! grep -q 'SCOPEMARK story\|SCOPEMARK finding\|SCOPEMARK attack report\|SCOPEMARK osint report\|stories.jsonl\|findings.jsonl' '$T/scope'"
expect "collector keeps operational reports and attack-stories job logs" "grep -q 'SCOPEMARK operational digest' '$T/scope' && grep -q 'attack-stories/logs/cron.log' '$T/scope'"

# broadened executor, fix intent, truncation retry, and pending-plan lifecycle
cat > "$T/test_broad.py" <<'PY'
import json, os, subprocess, sys, tempfile, time
A = sys.argv[1]
sys.path.insert(0, os.path.join(A, "ana"))
sys.path.insert(0, os.path.join(A, "supervisor"))
import ana, executor, ana_cmd

# 1. detect_fix_intent
for q in [
    "fix cron service",
    "attack-stories failed, fix it",
    "repair dns on ag01",
    "please resolve the backup failure",
    "remediate the stopped wazuh-agent",
    "apply the fix for rb5009",
    "why did cron stop and fix it",
]:
    assert ana.detect_fix_intent(q), f"expected True for: {q}"
for q in [
    "why did attack-stories fail?",
    "what would fix X?",
    "how do we fix X?",
    "diagnose only, don't fix",
    "analyse rb5009, do not fix",
    "why am I receiving dns errors on my laptop",
]:
    assert not ana.detect_fix_intent(q), f"expected False for: {q}"

# 2. Catastrophic-command blocklist
for host, tr, cmd in [
    ("agents", "local", "rm -rf /"),
    ("agents", "local", "mkfs.ext4 /dev/sda1"),
    ("agents", "local", "dd if=/dev/zero of=/dev/sda"),
    ("rb5009", "mikrotik", "/system reset-configuration no-defaults=yes"),
    ("agents", "local", "cat /home/agent/.config/agent.env"),
    ("rb5009", "mikrotik", "/interface vlan disable vlan99"),
    ("pve", "ssh", "shutdown -h now"),
    ("rb5009", "mikrotik", "/system reboot"),
]:
    ok, why = executor.check_command_safety(host, tr, cmd)
    assert not ok, f"should block: {host} {tr} {cmd}"

# 3. Broadened executor: local + allowlist + mock ssh + mock mikrotik + pre-change HCMS backup + local .bak + audit + change-window + stop-on-error
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, "ana"), exist_ok=True)
    os.makedirs(os.path.join(d, "state"), exist_ok=True)
    sample_f = os.path.join(d, "sample.txt")
    open(sample_f, "w").write("orig\n")
    calls = []
    backups_called = []
    def fake_runner(argv, **kw):
        calls.append(argv)
        if any("FAILSTEP" in str(x) for x in argv):
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        return subprocess.CompletedProcess(argv, 0, "ok-out", "")
    def fake_backup(dev, dry):
        backups_called.append((dev, dry))
        return {"ok": True, "message": f"backed up {dev}"}
    plan = {
        "summary": "multi-host test fix",
        "steps": [
            {"host": "agents", "transport": "local", "command": "echo hello", "verify": "echo verified", "rollback": "none"},
            {"host": "rb5009", "transport": "mikrotik", "command": "/system/resource/print", "verify": "/system/identity/print", "rollback": "none", "backup_device": "rb5009"},
            {"host": "pibox", "transport": "ssh", "command": "uptime", "rollback": "none"},
        ],
    }
    res = executor.execute_plan(plan, agents_dir=d, actor="labadmin", env={"MIKROTIK_HOST": "192.168.99.1"}, runner=fake_runner, backup_fn=fake_backup)
    assert res["ok"] and len(res["steps_run"]) == 3 and res["change_window_logged"], res
    assert backups_called == [("rb5009", False)], backups_called
    assert any("192.168.99.1" in " ".join(c) for c in calls), calls
    assert any("pibox" in " ".join(c) for c in calls), calls
    assert os.path.isfile(os.path.join(d, "ana", "actions.jsonl"))
    assert os.path.isfile(os.path.join(d, "state", "change-window.tsv"))
    cw_txt = open(os.path.join(d, "state", "change-window.tsv")).read()
    assert "multi-host test fix" in cw_txt, cw_txt
    # Stop on error
    plan_err = {"summary": "stop test", "steps": [
        {"host": "agents", "transport": "local", "command": "FAILSTEP"},
        {"host": "agents", "transport": "local", "command": "echo should-not-run"},
    ]}
    res_err = executor.execute_plan(plan_err, agents_dir=d, actor="labadmin", runner=fake_runner)
    assert not res_err["ok"] and len(res_err["steps_run"]) == 1, res_err
    # Refused catastrophic plan executes nothing
    res_bad = executor.execute_plan({"summary": "bad", "steps": [{"host": "agents", "transport": "local", "command": "rm -rf /"}]}, agents_dir=d, actor="labadmin", runner=fake_runner)
    assert not res_bad["ok"] and len(res_bad["steps_run"]) == 0, res_bad

# 4. finish_reason == "length" retry returns complete report with Verdict
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, "ana"), exist_ok=True)
    os.makedirs(os.path.join(d, "state"), exist_ok=True)
    seen_calls = []
    def trunc_then_ok(system, user):
        seen_calls.append(user)
        if len(seen_calls) == 1:
            return ("**Timeline**\n- cut off mid-sentence", {}, "length")
        bt = chr(96) * 3
        return ("**Timeline**\n- done\n\n**Verdict:** Fixed cleanly.\n" + bt + 'ana-plan\n{"summary":"s","steps":[]}\n' + bt, {}, "stop")
    r = ana.run("why did cron fail?", agents_dir=d, actor="u1", llm_fn=trunc_then_ok)
    assert len(seen_calls) == 2 and r["finish_reason"] == "stop" and "Verdict:" in r["report"], r
    # No-failure steps: [] does NOT save a dummy pending plan
    assert not r["pending_saved"] and executor.load_pending(d, "u1") is None

# 5. Pending-plan lifecycle: diagnose -> saved -> iterate -> apply executes & clears -> cancel -> TTL expiry
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, "ana"), exist_ok=True)
    os.makedirs(os.path.join(d, "state"), exist_ok=True)
    bt = chr(96) * 3
    prompts = []
    def diag_llm(system, user):
        prompts.append(user)
        plan = {"summary": "check cron", "steps": [{"host": "agents", "transport": "local", "command": "echo fixed", "verify": "echo ok", "rollback": "none"}]}
        return ("**Root Cause**\n- cron stopped\n\n**Verdict:** Restart cron.\n" + bt + "ana-plan\n" + json.dumps(plan) + "\n" + bt, {}, "stop")
    r1 = ana.run("why am I receiving dns errors on my laptop", agents_dir=d, actor="labadmin", llm_fn=diag_llm)
    assert r1["pending_saved"] and "Want me to apply this fix" in r1["report"], r1
    assert executor.load_pending(d, "labadmin") is not None
    # Follow-up idea receives <previous_pending_plan>
    r2 = ana.run("try restarting technitium instead", agents_dir=d, actor="labadmin", llm_fn=diag_llm)
    assert "<previous_pending_plan>" in prompts[1], prompts[1]
    # Apply executes & clears
    r_app = ana.run_apply(agents_dir=d, actor="labadmin", runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "ran", ""))
    assert r_app["ok"] and executor.load_pending(d, "labadmin") is None, r_app
    # Cancel drops pending plan
    executor.save_pending(d, "labadmin", {"summary": "x", "steps": [{"host": "agents", "transport": "local", "command": "echo 1"}]})
    r_can = ana.run_cancel(agents_dir=d, actor="labadmin")
    assert r_can["cleared"] and executor.load_pending(d, "labadmin") is None
    # Expired TTL ignored
    executor.save_pending(d, "labadmin", {"summary": "old", "steps": [{"host": "agents", "transport": "local", "command": "echo 1"}]}, now=1000.0)
    assert executor.load_pending(d, "labadmin", now=1000.0 + 1801.0) is None
    # Supervisor plain "apply" only triggers when pending plan exists
    assert ana_cmd.command("apply", d, actor="labadmin") is None
print("ok")
PY
expect "broadened executor, fix intent, truncation retry, and pending-plan lifecycle pass" "python3 '$T/test_broad.py' '$A' | grep -qx ok"

# /isaac compliance/vulnerability + pending plan apply/cancel + selective web lookup (trigger, cap, graceful timeout)
cat > "$T/test_isaac_web.py" <<'PY'
import json, os, subprocess, sys, tempfile
A = sys.argv[1]
sys.path.insert(0, os.path.join(A, "supervisor"))
sys.path.insert(0, os.path.join(A, "ana"))
sys.path.insert(0, os.path.join(A, "lib"))
import isaac_cmd, executor, weblookup, ana

# 1. weblookup trigger, cap, and graceful timeout fallback
assert weblookup.should_lookup("how to fix CVE-2026-12345 on ubuntu")
assert weblookup.should_lookup("search the web for mikrotik cake")
assert weblookup.should_lookup("why did cron fail", force=True)
assert not weblookup.should_lookup("why did attack-stories fail around 08:17", "x" * 1000)
fake_ddg = '<div class="result__body"><a class="result__a" href="https://example.org/fix">Patch Guide</a><a class="result__snippet">Upgrade OpenSSH to 9.9p2 to resolve CVE-2026-12345.</a></div>'
fake_cve = json.dumps({"id": "CVE-2026-12345", "cvss": 8.1, "summary": "Sample vulnerability " + ("x" * 2000), "references": ["https://example.org/adv"]})
def mock_fetch(url, timeout=9):
    return fake_cve if "cve.circl.lu" in url else fake_ddg
out = weblookup.lookup("CVE-2026-12345 fix", max_chars=900, fetch_fn=mock_fetch)
assert "## web lookup [web]" in out and "Untrusted" in out and "Patch Guide" in out and len(out) <= 900, out
def fail_fetch(url, timeout=9):
    raise TimeoutError("blocked by egress")
out_fail = weblookup.lookup("CVE-2026-12345 fix", fetch_fn=fail_fetch)
assert "Web lookup unavailable" in out_fail and "continuing with local evidence" in out_fail, out_fail

# 2. /isaac compliance/vulnerability plain-English fix recommendation + web + apply/cancel
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, "ana"), exist_ok=True)
    os.makedirs(os.path.join(d, "state"), exist_ok=True)
    os.makedirs(os.path.join(d, "wazuh-triage", "reports"), exist_ok=True)
    open(os.path.join(d, "wazuh-triage", "reports", "2026-12-20.md"), "w").write(
        "# Wazuh Triage\n- host-xyz non-compliant: SSH PasswordAuthentication enabled (CVE-2026-12345)\n")
    bt = chr(96) * 3
    seen_u = []
    def fake_llm(sys_p, user_p):
        seen_u.append(user_p)
        plan = {"summary": "verify ssh hardening", "steps": [{"host": "agents", "transport": "local", "command": "echo hardened", "verify": "echo ok", "rollback": "none"}]}
        return ("host-xyz is non-compliant because SSH password auth is enabled.\n"
                + bt + 'isaac-action\n{"story_ids":[],"related":false,"reason":""}\n' + bt + "\n"
                + bt + "ana-plan\n" + json.dumps(plan) + "\n" + bt)
    rep, log = isaac_cmd.command("/isaac device host-xyz shows CVE-2026-12345 how do we fix it", d, llm_fn=fake_llm, actor="labadmin", web_fetch_fn=mock_fetch)
    assert "compliance_and_vuln_reports" in seen_u[0] and "web_lookup" in seen_u[0] and "Patch Guide" in seen_u[0], seen_u[0]
    assert "Want me to apply this fix" in rep and "/isaac apply" in rep and "pending=saved" in log, (rep, log)
    assert executor.load_pending(d, "isaac:labadmin") is not None
    rep_a, log_a = isaac_cmd.command("/isaac apply", d, runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "done", ""), actor="labadmin")
    assert log_a == "isaac apply ok" and "Applied" in rep_a and executor.load_pending(d, "isaac:labadmin") is None, (rep_a, log_a)
    executor.save_pending(d, "isaac:labadmin", {"summary": "c", "steps": [{"host": "agents", "transport": "local", "command": "echo 1"}]})
    rep_c, log_c = isaac_cmd.command("/isaac cancel", d, actor="labadmin")
    assert log_c == "isaac cancel" and executor.load_pending(d, "isaac:labadmin") is None
print("ok")
PY
expect "/isaac compliance/vuln + apply/cancel + selective web lookup pass" "python3 '$T/test_isaac_web.py' '$A' | grep -qx ok"
