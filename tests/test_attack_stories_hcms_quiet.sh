#!/bin/bash
# attack-stories 0010: file-integrity alerts under package paths inside an HCMS upgrade window are dropped. Offline.
. "$(dirname "$0")/lib.sh"
out=$(cd "$AGENTS_DIR/attack-stories" && python3 - <<'PY'
import datetime as dt, json, sys, types
import stories as S
jobs = [
  {"kind": "upgrade_apply", "dry_run": False, "status": "succeeded", "started_at": "2026-12-06T21:05:00Z",
   "finished_at": "2026-12-06T21:10:00Z", "payload": {"device_ids": ["d1", "d2", "d3"]}},
  {"kind": "upgrade_apply", "dry_run": True, "status": "succeeded", "started_at": "2026-12-01T00:00:00Z",
   "finished_at": "2026-12-01T00:05:00Z", "payload": {"device_ids": ["d4"]}},
  {"kind": "upgrade_plan", "dry_run": False, "status": "succeeded", "started_at": "2026-12-02T00:00:00Z",
   "finished_at": "2026-12-02T00:05:00Z", "payload": {"device_ids": ["d4"]}}]
class Fake:
    def __init__(self, url): pass
    def login(self, u, p): pass
    def call(self, m, path):
        return [{"id": "d1", "name": "bunode1"}, {"id": "d2", "name": "buauth"}, {"id": "d3", "name": "pve"},
                {"id": "d4", "name": "pibox"}] if path == "/api/devices" else jobs
sys.modules["hcms_client"] = types.SimpleNamespace(Hcms=Fake)
e = {"HCMS_URL": "http://x", "HCMS_USER": "u", "HCMS_PASSWORD": "p"}
w = S.hcms_upgrade_windows(e)
r = {"hosts": sorted(w)}
def ev(agent, path, ts, rule="550"):
    return S.upgrade_quiet({"agent": {"name": agent}, "syscheck": {"path": path}, "@timestamp": ts}, {"id": rule}, w)
r["bin_in_window"] = ev("bunode1", "/usr/bin/ls", "2026-12-06T21:41:00Z")
r["certs_alias"] = ev("bauth", "/etc/ssl/certs/x.pem", "2026-12-07T09:00:00Z", "553")
r["proxmox_alias"] = ev("proxmox", "/usr/sbin/pct", "2026-12-06T21:06:00Z")
r["after_window"] = ev("bunode1", "/usr/bin/ls", "2026-12-07T11:00:00Z")
r["before_window"] = ev("bunode1", "/usr/bin/ls", "2026-12-06T20:00:00Z")
r["sshd_config"] = ev("bunode1", "/etc/ssh/sshd_config", "2026-12-06T21:41:00Z")
r["home"] = ev("bunode1", "/root/.ssh/authorized_keys", "2026-12-06T21:41:00Z")
r["other_rule"] = ev("bunode1", "/usr/bin/ls", "2026-12-06T21:41:00Z", "5902")
r["dry_run_host"] = ev("pibox", "/usr/bin/ls", "2026-12-01T00:03:00Z")
class Boom(Fake):
    def login(self, u, p): raise OSError("down")
sys.modules["hcms_client"] = types.SimpleNamespace(Hcms=Boom)
r["hcms_down"] = S.hcms_upgrade_windows(e)
r["no_env"] = S.hcms_upgrade_windows({})
print(json.dumps(r))
PY
)
j() { python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$out" "$1"; }
expect "windows keyed by Wazuh agent names (aliases applied), dry runs and plans ignored" "[ \"\$(j hosts)\" = \"['bauth', 'bunode1', 'proxmox']\" ]"
expect "package binary change after the upgrade is quiet" "[ \"\$(j bin_in_window)\" = True ]"
expect "ca-certificates removal on an aliased host is quiet" "[ \"\$(j certs_alias)\" = True ]"
expect "pve maps to agent proxmox" "[ \"\$(j proxmox_alias)\" = True ]"
expect "after the window: alerts" "[ \"\$(j after_window)\" = False ]"
expect "before the upgrade: alerts" "[ \"\$(j before_window)\" = False ]"
expect "sshd_config change still alerts" "[ \"\$(j sshd_config)\" = False ]"
expect "authorized_keys change still alerts" "[ \"\$(j home)\" = False ]"
expect "non-FIM rule still alerts" "[ \"\$(j other_rule)\" = False ]"
expect "dry-run upgrade gives no window" "[ \"\$(j dry_run_host)\" = False ]"
expect "HCMS down: no windows" "[ \"\$(j hcms_down)\" = '{}' ]"
expect "no HCMS env: no windows" "[ \"\$(j no_env)\" = '{}' ]"
out2=$(cd "$AGENTS_DIR/attack-stories" && python3 - <<'PY'
import json, sys, types
import stories as S
jobs = [{"kind": "upgrade_apply", "dry_run": False, "status": "succeeded", "started_at": "2026-12-06T21:05:00Z",
         "finished_at": "2026-12-06T21:10:00Z", "payload": {"device_ids": ["d9"]}}]
class Fake:
    def __init__(self, url): pass
    def login(self, u, p): pass
    def call(self, m, path):
        return [{"id": "d9", "name": "agents"}] if path == "/api/devices" else jobs
sys.modules["hcms_client"] = types.SimpleNamespace(Hcms=Fake)
w = S.hcms_upgrade_windows({"HCMS_URL": "http://x", "HCMS_USER": "u", "HCMS_PASSWORD": "p"})
def ev(agent):
    return S.upgrade_quiet({"agent": {"name": agent}, "syscheck": {"path": "/usr/bin/ls"}, "@timestamp": "2026-12-06T21:41:00Z"}, {"id": "550"}, w)
print(json.dumps({"hosts": sorted(w), "new": ev("agent-box")}))
PY
)
j2() { python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$out2" "$1"; }
expect "agent box upgrade window maps agents to Wazuh agent-box" "[ \"\$(j2 hosts)\" = \"['agent-box']\" ]"
expect "Wazuh agent-box is quiet inside the window" "[ \"\$(j2 new)\" = True ]"
