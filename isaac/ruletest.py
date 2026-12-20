"""isaac rule proposals: structure check, tool test and auto-deploy of alert-only rules (lab-automation-plan 0008
decision 14: alert-only Suricata and Wazuh rules deploy automatically after their offline test, suricata -T and
wazuh-logtest; drop rules need the admin's approval).

structure()  local, no network: a Suricata rule must be one `alert` rule (never drop, reject, pass or rejectsrc) with a
             sid in the proposal range; a Wazuh rule must parse as XML, be one rule with an id in range, level at most
             max_wazuh_level and no active-response. Anything else is `needs approval` and is never tested or deployed.
process()    structure, then the tool test over a restricted ssh key (forced command on the target), then, only when
             the target is enabled and every test passed, the deploy. A target with an empty host or enabled false is
             reported as `not configured` and nothing is sent. Suricata is tested only: fw-edge takes its rules from a
             pinned drop-in (opnsense-edge-firewall 0026), so a deploy needs the admin.
The forced commands live in isaac/targets/. Stdlib only; `run` is injectable for offline tests.
"""
import ipaddress, json, re, subprocess
import xml.etree.ElementTree as ET

SURI = re.compile(r'^alert (?:ip|tcp|udp|icmp) (?P<ip>[0-9a-fA-F:.]+) any -> \$HOME_NET any \((?P<opts>[^\n]*)\)$')
DELIM = "\n---SAMPLE---\n"


def sample_eve(ip):
    """A synthetic Suricata eve alert from ip, the event wazuh-logtest feeds the proposed Wazuh rule."""
    return json.dumps({"timestamp": "2026-12-19T00:00:00.000000+0000", "event_type": "alert", "src_ip": ip, "src_port": 40000,
                       "dest_ip": "10.20.0.7", "dest_port": 443, "proto": "TCP",
                       "alert": {"action": "allowed", "gid": 1, "signature_id": 2000000, "rev": 1,
                                 "signature": "isaac logtest sample", "category": "Attempted Information Leak", "severity": 2}})


def structure(suri, wazuh, ip, cfg):
    """{'suricata': (ok, why), 'wazuh': (ok, why)}; ok False means a person must approve it."""
    rt = cfg.get("rule_test", {})
    lo, hi = rt.get("sid_range", [9100000, 9199999])
    rlo, rhi = rt.get("rule_id_range", [190000, 199999])
    out = {}
    try:
        ipaddress.ip_address(ip)
        m = SURI.match(suri.strip())
        sid = re.search(r"\bsid:(\d+);", suri)
        if not m or m["ip"] != ip:
            out["suricata"] = (False, "not a single alert rule for this address")
        elif re.search(r"\b(drop|reject|rejectsrc|rejectdst|rejectboth|pass)\b\s", suri.split("(")[0]):
            out["suricata"] = (False, "drop, reject or pass action needs approval")
        elif not sid or not lo <= int(sid[1]) <= hi:
            out["suricata"] = (False, "sid outside the proposal range")
        else:
            out["suricata"] = (True, f"alert-only, sid {sid[1]}")
    except ValueError:
        out["suricata"] = (False, "not an address")
    try:
        root = ET.fromstring(wazuh)
        rules = list(root.iter("rule"))
        r = rules[0] if len(rules) == 1 else None
        if r is None:
            out["wazuh"] = (False, "expected exactly one rule")
        elif not rlo <= int(r.get("id", 0)) <= rhi:
            out["wazuh"] = (False, "rule id outside the proposal range")
        elif int(r.get("level", 99)) > int(rt.get("max_wazuh_level", 10)):
            out["wazuh"] = (False, "level above the alert-only ceiling")
        elif list(root.iter("active-response")) or list(root.iter("command")):
            out["wazuh"] = (False, "active response needs approval")
        else:
            out["wazuh"] = (True, f"alert-only, rule {r.get('id')} level {r.get('level')}")
    except (ET.ParseError, ValueError):
        out["wazuh"] = (False, "XML does not parse")
    return out


def _ssh(t, verb, text, run):
    cmd = ["ssh", "-i", t["key"], "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes",
           "-o", "UserKnownHostsFile=" + t["known_hosts"], f'{t["user"]}@{t["host"]}', verb]
    try:
        r = run(cmd, input=text, capture_output=True, text=True, timeout=90)
    except Exception as e:
        return {"ok": False, "why": f"ssh failed ({type(e).__name__})"}
    return {"ok": r.returncode == 0, "rc": r.returncode, "why": (r.stdout or r.stderr or "").strip()[:300]}


def process(suri, wazuh, ip, cfg, run=None):
    """Result dict per target: structure, test, deployed. Never raises, never deploys unless every gate passed."""
    run = run or subprocess.run
    rt = cfg.get("rule_test", {})
    st = structure(suri, wazuh, ip, cfg)
    res = {}
    for kind, text in (("suricata", suri), ("wazuh", wazuh)):
        ok, why = st[kind]
        r = {"structure": why, "tested": False, "deployed": False}
        res[kind] = r
        if not ok:
            r["status"] = "needs approval: " + why
            continue
        t = rt.get(kind, {})
        if not (t.get("enabled") and t.get("host")):
            r["status"] = "structure ok; tool test not run (target not configured)"
            continue
        payload = text + (DELIM + sample_eve(ip) if kind == "wazuh" else "")
        tr = _ssh(t, "test-" + kind, payload, run)
        r["tested"], r["test"] = True, tr
        if not tr["ok"]:
            r["status"] = "tool test failed: " + tr["why"]
            continue
        if kind == "suricata":
            r["status"] = "tool test passed; deploy needs the admin (fw-edge rules come from the pinned drop-in)"
            continue
        dr = _ssh(t, "deploy-" + kind, payload, run)
        r["deployed"], r["deploy"] = dr["ok"], dr
        r["status"] = "tool test passed; deployed" if dr["ok"] else "tool test passed; deploy failed: " + dr["why"]
    return res
