"""isaac external-pair context (lab-automation-plan 0005): GeoIP, NPM exposure, rule proposals.

geo()          country/city and 14-day alert count for an address, from the Wazuh indexer's own GeoLocation
               fields (wazuh-suricata-geoip 0001 puts them on Suricata alerts too). Read-only.
npm_exposure() 2xx responses NPM sent to that client, from NPM's proxy-host access logs (wazuh-mikrotik-npm-rules
               0009). Those logs exist only inside the NPM container on pibox, so with no log path it says so.
propose()      text of a Suricata alert rule and a MITRE-tagged Wazuh rule for an unexplained external source.
               Proposals are files; ruletest.py checks them and deploys only alert-only Wazuh rules that passed their tool test.
"""
import base64, glob, hashlib, json, os, re, ssl, urllib.request

NPM_LINE = re.compile(r'\[(?P<t>[^\]]+)\] \S+ \S+ (?P<status>\d{3}) .*?"(?P<path>[^"]*)" \[Client (?P<ip>[^\]]+)\] \[Length (?P<len>\d+)\]')


def _search(env, q):
    req = urllib.request.Request(env["WAZUH_INDEXER_URL"].rstrip("/") + "/wazuh-alerts-*/_search", data=json.dumps(q).encode(),
                                 method="POST", headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(
                                     f'{env["WAZUH_INDEXER_USER"]}:{env["WAZUH_INDEXER_PASS"]}'.encode()).decode()})
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE   # self-signed, VLAN 99
    return json.load(urllib.request.urlopen(req, timeout=30, context=ctx))


def geo(ip, env, search=_search, days=14):
    """{'country', 'city', 'alerts', 'rules': [...]} or {'unavailable': why}."""
    q = {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["GeoLocation", "rule.id", "rule.description"],
         "track_total_hits": True, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}], "minimum_should_match": 1,
                                                      "should": [{"term": {"data.srcip": ip}}, {"term": {"data.src_ip": ip}}]}}}
    try:
        r = search(env, q)
    except Exception as e:           # no credentials in env, indexer down, bad answer: the verdict still stands
        return {"unavailable": f"indexer query failed ({type(e).__name__})"}
    n = r.get("hits", {}).get("total", {}).get("value", 0)
    hit = (r.get("hits", {}).get("hits") or [{}])[0].get("_source", {})
    g = hit.get("GeoLocation", {}) or {}
    return {"country": g.get("country_name", "unknown"), "city": g.get("city_name", ""), "alerts": n,
            "last_rule": (hit.get("rule", {}) or {}).get("description", "")}


def _summ(ip, lines):
    hits = []
    for line in lines:
        m = NPM_LINE.search(line)
        if m and m["ip"] == ip and m["status"].startswith("2"):
            hits.append({"t": m["t"], "path": m["path"], "status": m["status"], "length": int(m["len"])})
    return hits


def npm_exposure_ssh(ip, cfg, run=None):
    """2xx responses to this client from the NPM host over the restricted key (pibox/npm-exposure-install.sh)."""
    import subprocess, ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"unavailable": "not an address"}
    cmd = ["ssh", "-i", cfg["key"], "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes",
           "-o", "UserKnownHostsFile=" + cfg["known_hosts"], f'{cfg["user"]}@{cfg["host"]}', ip]
    try:
        r = (run or subprocess.run)(cmd, capture_output=True, text=True, timeout=40)
    except Exception as e:
        return {"unavailable": f"ssh to the NPM host failed ({type(e).__name__})"}
    if r.returncode != 0:
        return {"unavailable": f"ssh to the NPM host exited {r.returncode}"}
    hits = _summ(ip, r.stdout.splitlines())
    return {"via": "ssh", "ok_responses": len(hits), "first": hits[0] if hits else None, "last": hits[-1] if hits else None}


def npm_exposure(ip, paths):
    """2xx responses to this client in the given NPM access logs: list of {t, path, status, length}."""
    files = [f for p in paths for f in sorted(glob.glob(p))]
    if not files:
        return {"unavailable": "no NPM log path given; the logs live only inside the NPM container on pibox (wazuh-mikrotik-npm-rules 0009)"}
    hits = []
    for f in files:
        try:
            for line in open(f, errors="replace"):
                if ip not in line:
                    continue
                m = NPM_LINE.search(line)
                if m and m["ip"] == ip and m["status"].startswith("2"):
                    hits.append({"t": m["t"], "path": m["path"], "status": m["status"], "length": int(m["len"])})
        except OSError:
            pass
    return {"files": len(files), "ok_responses": len(hits), "first": hits[0] if hits else None, "last": hits[-1] if hits else None}


def propose(ip, finding):
    """(suricata_rule, wazuh_rule_xml, notes) for an unexplained external source. ip must be a plain address."""
    h = int(hashlib.sha1(ip.encode()).hexdigest()[:6], 16)
    sid, rid = 9100000 + h % 90000, 190000 + h % 9999
    tech = (finding.get("attack") or ["T1595"])
    tech = tech[0] if isinstance(tech, list) else tech
    what = (finding.get("summary") or "unexplained external source")[:80].replace('"', "'")
    suri = f'alert ip {ip} any -> $HOME_NET any (msg:"isaac: unexplained external source {ip}"; classtype:attempted-recon; sid:{sid}; rev:1; metadata:mitre_technique_id {tech};)'
    wazuh = (f'<group name="isaac,">\n  <rule id="{rid}" level="10">\n    <if_group>suricata</if_group>\n'
             f'    <field name="src_ip">^{re.escape(ip)}$</field>\n    <description>isaac: unexplained external source {ip} ({what})</description>\n'
             f'    <mitre><id>{tech}</id></mitre>\n  </rule>\n</group>')
    notes = (f"Suricata sid {sid} and Wazuh rule id {rid} come from a hash of the address: check both against the live rule sets "
             "for a collision. isaac runs ruletest.py next (structure, then suricata -T and wazuh-logtest on the targets in config "
             "rule_test; an alert-only Wazuh rule deploys when both pass, Suricata and drop rules wait for the admin, 0008 decision 14).")
    return suri, wazuh, notes
