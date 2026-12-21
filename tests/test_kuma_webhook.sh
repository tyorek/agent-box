#!/bin/bash
# supervisor/kuma_webhook.py + server.py /api/kuma-webhook (lab-automation-plan 0017, 0008, 0038, 0039).
. "$(dirname "$0")/lib.sh"

# Create isolated agents tree in $T/agents
A="$T/iso"
mkdir -p "$A/lib" "$A/supervisor/state" "$A/supervisor/approvals" "$A/supervisor/logs" \
         "$A/isaac" "$A/ana" "$A/attack-stories" "$A/anomaly-engine" "$A/daily-digest" "$A/state"
cp "$AGENTS_DIR"/lib/*.py "$A/lib/"
cp "$AGENTS_DIR"/supervisor/*.py "$A/supervisor/"
printf "#!/bin/bash\nexit 0\n" > "$A/daily-digest/run.sh"; chmod +x "$A/daily-digest/run.sh"
cp "$AGENTS_DIR/isaac/isaac.py" "$A/isaac/"
cp "$AGENTS_DIR/ana/actions.py" "$A/ana/"
cp "$AGENTS_DIR/agents.json" "$A/"

# Minimal isaac config + change window + attack-stories on_ack hook
cp "$AGENTS_DIR/anomaly-engine/config.json" "$A/anomaly-engine/config.json"

cat > "$A/isaac/config.json" <<'JSON'
{
  "agent_box": ["192.168.99.3"],
  "agent_window_min": 30,
  "hosts": {},
  "known_good": [],
  "maintenance": [
    {"what": "agent box read-only poll", "src": ["192.168.99.3"], "dst": ["192.168.99.2"], "ports": [8006, 22], "ref": "test-adr"}
  ]
}
JSON

cat > "$A/attack-stories/after_ack.py" <<'PY'
import json, os, sys
here = os.path.dirname(os.path.realpath(__file__))
with open(os.path.join(here, "on_ack_ran.flag"), "w") as f:
    f.write("ran\n")
PY

cat > "$A/attack-stories/last_status.json" <<'JSON'
{"alert": true, "alert_ids": ["a1b2c3d4e5"], "ids": ["a1b2c3d4e5"]}
JSON

cat > "$A/attack-stories/stories.jsonl" <<'JSONL'
{"id":"a1b2c3d4e5","severity":"medium","tactics":["discovery"],"src":"192.168.99.3","dst":"192.168.99.2","port":8006,"latest":"2026-12-21T08:00:00-06:00","summary":"routine poll"}
{"id":"c000000001","severity":"critical","tactics":["discovery"],"src":"192.168.99.3","dst":"192.168.99.2","port":8006,"latest":"2026-12-21T08:00:00-06:00","summary":"critical event"}
{"id":"c000000002","severity":"medium","tactics":["credential-access"],"src":"192.168.99.3","dst":"192.168.99.2","port":22,"latest":"2026-12-21T08:00:00-06:00","summary":"credential dump"}
{"id":"f000000003","severity":"medium","tactics":["discovery"],"src":"198.51.100.77","dst":"192.168.5.5","port":445,"latest":"2026-12-21T08:00:00-06:00","summary":"unknown scanner"}
JSONL

# 1. LAN-only & shared-secret auth checks
out=$(AGENTS_DIR="$A" python3 - <<'PY'
import os, sys
A = os.environ["AGENTS_DIR"]
sys.path.insert(0, os.path.join(A, "supervisor"))
import kuma_webhook as kw

env = {"KUMA_WEBHOOK_SECRET": "top-secret-test-key"}
assert kw.is_lan_ip("127.0.0.1")
assert kw.is_lan_ip("192.168.99.7")
assert kw.is_lan_ip("fd12:3456:789a:99::7")
assert kw.is_lan_ip("::ffff:192.168.99.7")
assert not kw.is_lan_ip("8.8.8.8")
assert not kw.is_lan_ip("2606:4700:4700::1111")

ok, code, _ = kw.check_auth("8.8.8.8", {"X-Kuma-Webhook-Secret": "top-secret-test-key"}, env=env, agents_dir=A)
assert not ok and code == 403, (ok, code)

ok, code, _ = kw.check_auth("192.168.99.7", {"X-Kuma-Webhook-Secret": "top-secret-test-key", "X-Forwarded-For": "1.2.3.4"}, env=env, agents_dir=A)
assert not ok and code == 403, (ok, code)

ok, code, _ = kw.check_auth("192.168.99.7", {"X-Kuma-Webhook-Secret": "wrong"}, env=env, agents_dir=A)
assert not ok and code == 401, (ok, code)

ok, code, _ = kw.check_auth("192.168.99.7", {"X-Kuma-Webhook-Secret": "top-secret-test-key"}, env={}, agents_dir=A)
assert not ok and code == 503, (ok, code)

ok, code, _ = kw.check_auth("192.168.99.7", {"X-Kuma-Webhook-Secret": "top-secret-test-key"}, env=env, agents_dir=A)
assert ok and code == 200, (ok, code)

ok, code, _ = kw.check_auth("192.168.99.7", {"Authorization": "Bearer top-secret-test-key"}, env=env, agents_dir=A)
assert ok and code == 200, (ok, code)
print("AUTH_OK")
PY
)
expect "LAN-only and shared-secret auth enforced" "echo '$out' | grep -qx 'AUTH_OK'"

# 2. Payload parsing, UP ignore, self-loop ignore, dedup cooldown
out=$(AGENTS_DIR="$A" python3 - <<'PY'
import os, sys
A = os.environ["AGENTS_DIR"]
sys.path.insert(0, os.path.join(A, "supervisor"))
import kuma_webhook as kw

r_up = kw.handle_webhook({"monitor": {"id": 13, "name": "attack-stories"}, "heartbeat": {"status": 1, "msg": "ok"}, "msg": "[attack-stories] Up"}, agents_dir=A)
assert r_up.get("ignored") == "status_up", r_up

r_self = kw.handle_webhook({"monitor": {"id": 8, "name": "supervisor approvals"}, "heartbeat": {"status": 0, "msg": "1 waiting"}}, agents_dir=A)
assert r_self.get("ignored") == "self_loop", r_self

# Dry-run test does not mutate state or post to discord
posted = []
r_dry = kw.handle_webhook(
    {"monitor": {"id": 99, "name": "[TEST] attack-stories"}, "heartbeat": {"status": 0, "msg": "story a1b2c3d4e5"}},
    agents_dir=A,
    llm_fn=lambda s, u: '{"verdict":"known_benign","reason":"matches known_good","proposed_fix":"none"}',
    discord_fn=lambda v, t: posted.append(t) or True,
)
assert r_dry["dry_run"] is True and r_dry["action"] == "auto_acked", r_dry
assert not posted, "dry_run must not post to Discord"
assert not os.path.exists(os.path.join(A, "state", "acks.json")), "dry_run must not write acks.json"
print("PARSE_OK")
PY
)
expect "UP ignored, self-loop ignored, dry_run side-effect free" "echo '$out' | grep -qx 'PARSE_OK'"

# 3. /isaac auto-ack on verified declared known_good + on_ack hook + Discord post + cooldown dedup
out=$(AGENTS_DIR="$A" python3 - <<'PY'
import json, os, sys
A = os.environ["AGENTS_DIR"]
sys.path.insert(0, os.path.join(A, "supervisor"))
import kuma_webhook as kw

posted = []
queued = []
r1 = kw.handle_webhook(
    {"monitor": {"id": 13, "name": "attack-stories"}, "heartbeat": {"status": 0, "msg": "new story a1b2c3d4e5"}},
    agents_dir=A,
    llm_fn=lambda s, u: '{"verdict":"known_benign","reason":"known_good agent box poll","proposed_fix":"none"}',
    queue_approval_fn=lambda *a: queued.append(a) or "app-1",
    discord_fn=lambda v, t: posted.append(t) or True,
)
assert r1["action"] == "auto_acked" and r1["acked_ids"] == ["a1b2c3d4e5"], r1
assert not queued, "auto-acked story should not queue approval"
assert len(posted) == 1 and "Auto-Ack" in posted[0] and "a1b2c3d4e5" in posted[0], posted
assert os.path.exists(os.path.join(A, "attack-stories", "on_ack_ran.flag")), "on_ack hook did not run"
acks = json.load(open(os.path.join(A, "state", "acks.json")))
assert "attack-stories:a1b2c3d4e5" in acks and acks["attack-stories:a1b2c3d4e5"]["status"] == "handled"

# Identical down within cooldown -> deduped
r2 = kw.handle_webhook(
    {"monitor": {"id": 13, "name": "attack-stories"}, "heartbeat": {"status": 0, "msg": "new story a1b2c3d4e5"}},
    agents_dir=A,
    llm_fn=lambda s, u: (_ for _ in ()).throw(AssertionError("should not call LLM when deduped")),
)
assert r2.get("deduped") is True, r2
print("ISAAC_ACK_OK")
PY
)
expect "/isaac auto-acks verified known_good, runs on_ack, posts to Discord, and dedups repeats" "echo '$out' | grep -qx 'ISAAC_ACK_OK'"

# 4. /isaac safety refusals: critical, blocked tactic, unmatched source (fact-check), and 3x-in-24h
out=$(AGENTS_DIR="$A" python3 - <<'PY'
import os, sys
A = os.environ["AGENTS_DIR"]
sys.path.insert(0, os.path.join(A, "supervisor"))
import kuma_webhook as kw

def run_case(sid, llm_verdict="maintenance"):
    queued = []
    posted = []
    res = kw.handle_webhook(
        {"monitor": {"id": 13, "name": "attack-stories"}, "heartbeat": {"status": 0, "msg": f"story {sid}"}},
        agents_dir=A,
        env={"KUMA_TRIAGE_COOLDOWN_SEC": "0"},
        llm_fn=lambda s, u: f'{{"verdict":"{llm_verdict}","reason":"test","proposed_fix":"inspect {sid}"}}',
        queue_approval_fn=lambda *a: queued.append(a) or f"app-{sid}",
        discord_fn=lambda v, t: posted.append(t) or True,
    )
    return res, queued, posted

# Reset state file for clean counts
os.remove(os.path.join(A, "supervisor", "state", "kuma_triage.json"))

# 4a. Critical severity -> NEVER auto-ack
r, q, p = run_case("c000000001")
assert r["action"] == "escalated" and any("critical" in x for x in r["refuse_reasons"]), r
assert len(q) == 1 and len(p) == 1

# 4b. Blocked tactic (credential-access) -> NEVER auto-ack
r, q, p = run_case("c000000002")
assert r["action"] == "escalated" and any("blocked tactic" in x for x in r["refuse_reasons"]), r
assert len(q) == 1

# 4c. Fact-check: LLM claims maintenance, but deterministic isaac.judge has no declared match -> NEVER auto-ack
os.remove(os.path.join(A, "supervisor", "state", "kuma_triage.json"))
r, q, p = run_case("f000000003", llm_verdict="maintenance")
assert r["action"] == "escalated" and any("no declared" in x for x in r["refuse_reasons"]), r

# 4d. 0008 decision 17: 3rd firing in 24h -> NEVER auto-ack even for known_good
os.remove(os.path.join(A, "supervisor", "state", "kuma_triage.json"))
r1, _, _ = run_case("a1b2c3d4e5", llm_verdict="known_benign")
r2, _, _ = run_case("a1b2c3d4e5", llm_verdict="known_benign")
r3, q3, _ = run_case("a1b2c3d4e5", llm_verdict="known_benign")
assert r1["action"] == "auto_acked" and r2["action"] == "auto_acked", (r1, r2)
assert r3["action"] == "escalated" and any("3x in 24h" in x for x in r3["refuse_reasons"]), r3
assert len(q3) == 1
print("ISAAC_GATES_OK")
PY
)
expect "/isaac refuses critical, blocked tactics, fact-check mismatch, and 3rd firing in 24h" "echo '$out' | grep -qx 'ISAAC_GATES_OK'"

# 5. /ana operational path: allowlisted rerun-agent + recovery cooldown + non-allowlisted escalation
out=$(AGENTS_DIR="$A" python3 - <<'PY'
import os, subprocess, sys
A = os.environ["AGENTS_DIR"]
sys.path.insert(0, os.path.join(A, "supervisor"))
import kuma_webhook as kw

os.remove(os.path.join(A, "supervisor", "state", "kuma_triage.json"))
ran_cmds = []
def fake_runner(cmd, **kw_args):
    ran_cmds.append(cmd)
    return subprocess.CompletedProcess(cmd, 0, stdout="started daily-digest\n", stderr="")

posted = []
queued = []
# 5a. Runnable agent monitor -> /ana + auto rerun-agent daily-digest
r1 = kw.handle_webhook(
    {"monitor": {"id": 3, "name": "daily-digest"}, "heartbeat": {"status": 0, "msg": "No heartbeat"}},
    agents_dir=A,
    env={"KUMA_TRIAGE_COOLDOWN_SEC": "0", "KUMA_RECOVERY_COOLDOWN_SEC": "3600"},
    ana_run_fn=lambda **k: {"ok": True, "reply": "Verdict: daily-digest missed cron window. Rerun daily-digest."},
    runner=fake_runner,
    queue_approval_fn=lambda *a: queued.append(a) or "app-ana-1",
    discord_fn=lambda v, t: posted.append(t) or True,
)
assert r1["route"] == "ana" and r1["action"] == "auto_recovered", r1
assert len(ran_cmds) == 1 and "daily-digest" in " ".join(ran_cmds[0]), ran_cmds
assert len(posted) == 1 and "Auto-Recovery" in posted[0]

# 5b. Repeat within recovery cooldown -> escalated instead of thrashing rerun-agent
r2 = kw.handle_webhook(
    {"monitor": {"id": 3, "name": "daily-digest"}, "heartbeat": {"status": 0, "msg": "Still down"}},
    agents_dir=A,
    env={"KUMA_TRIAGE_COOLDOWN_SEC": "0", "KUMA_RECOVERY_COOLDOWN_SEC": "3600"},
    ana_run_fn=lambda **k: {"ok": True, "reply": "Verdict: still failing."},
    runner=fake_runner,
    queue_approval_fn=lambda *a: queued.append(a) or "app-ana-2",
    discord_fn=lambda v, t: posted.append(t) or True,
)
assert r2["action"] == "escalated" and any("cooldown" in x for x in r2["refuse_reasons"]), r2
assert len(ran_cmds) == 1, "must not re-run during recovery cooldown"
assert len(queued) == 1

# 5c. Non-allowlisted infra monitor (pibox SMB) -> /ana escalates to approval queue, runs nothing
r3 = kw.handle_webhook(
    {"monitor": {"id": 6, "name": "pibox SMB"}, "heartbeat": {"status": 0, "msg": "connect ECONNREFUSED"}},
    agents_dir=A,
    ana_run_fn=lambda **k: {"ok": True, "reply": "SPOF: pibox AD trust expired. Proposed fix: rejoin AD on pibox."},
    runner=fake_runner,
    queue_approval_fn=lambda *a: queued.append(a) or "app-ana-3",
    discord_fn=lambda v, t: posted.append(t) or True,
)
assert r3["route"] == "ana" and r3["action"] == "escalated" and r3["approval_id"] == "app-ana-3", r3
assert len(ran_cmds) == 1
print("ANA_OK")
PY
)
expect "/ana auto-recovers allowlisted agent once, respects recovery cooldown, and escalates non-allowlisted alarms" "echo '$out' | grep -qx 'ANA_OK'"

# 6. server.py queue_triage_approval + decide_approval (approve & deny)
out=$(AGENTS_DIR="$A" SUPERVISOR_HOME="$T" SUPERVISOR_DIR="$A/supervisor" SUPERVISOR_APPROVALS="$A/supervisor/approvals" python3 - <<'PY'
import os, sys
A = os.environ["AGENTS_DIR"]
sys.path.insert(0, os.path.join(A, "supervisor"))
src = open(os.path.join(A, "supervisor", "server.py")).read()
cut = src.index("def kuma_loop")
g = {"__file__": os.path.join(A, "supervisor", "server.py"), "__name__": "chk"}
exec(compile(src[:cut], "server.py", "exec"), g)

aid1 = g["queue_triage_approval"]("pibox SMB", "ana", "ECONNREFUSED", "Proposed fix: check smbd", "tr-001")
res1 = g["decide_approval"](aid1, "approve", "127.0.0.1")
assert res1.get("ok") and res1.get("status") == "approved", res1

aid2 = g["queue_triage_approval"]("attack-stories", "isaac", "story c000000001", "Inspect critical alert", "tr-002")
res2 = g["decide_approval"](aid2, "deny", "127.0.0.1")
assert res2.get("ok") and res2.get("status") == "denied", res2
print("APPROVAL_OK")
PY
)
expect "server.py triage approvals queue, approve, and deny cleanly" "echo '$out' | grep -qx 'APPROVAL_OK'"

