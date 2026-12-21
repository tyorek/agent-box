#!/usr/bin/env python3
"""attack-stories (P11/P12, 2026-11-24): bundle ATT&CK-tagged Wazuh alerts and anomaly-engine findings into
per-entity attacker stories, have the local model explain them, and send high-severity stories to Grok.

Flow (every 5 minutes, run.sh; judging at most hourly, agent-box-platform 0019):
  1. Collect the last WINDOW_HOURS of
       - Wazuh alerts with an ATT&CK technique and level >= MIN_LEVEL (read-only indexer user), and
       - anomaly-engine findings (findings.jsonl; learn.jsonl too while the engine is in burn-in, marked as such).
  2. Pull entities out of each event: source IP, user, host. Hub entities that every event shares (the DCs, the
     siem, the admin desktop's MAC, machine accounts, SYSTEM...) are listed in config.json and never link events.
  3. Events that share an entity are joined (union-find); each group is a story. Techniques map to tactics, and the
     tactics are put in kill-chain order.
  4. Severity is rule-based, not model-based: tactic breadth, highest level and a few "this matters" tactics.
  5. Stories that are new or grew since the last run are judged one at a time (2026-12-01): each story alone goes
     to llm-report with --check-facts (lib/factcheck.py), so the model sees no other story to mix it up with and a
     draft stating anything not in that story's data is never delivered. The model writes only the judgement (verdict
     line, What happened / Attack or admin? / Next step); the id, severity, tactics, counts, span, entities and event
     table are printed by this script from the data, and the report's verdict line is assembled here from the
     per-story verdicts. Only a high or critical story may escalate to Grok (P12); the rest run local-only. A
     story whose judgement fails keeps its facts and says the model text was withheld.
  6. stories.jsonl keeps every current story for the dashboard (P13) and the digest.

Stdlib only. Usage: stories.py [--dry-run] [--hours N]
"""
import argparse, base64, tempfile, collections, datetime as dt, hashlib, ipaddress, json, os, re, ssl, subprocess, sys, urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib"))
import agentlib  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = json.load(open(os.path.join(HERE, "config.json")))
TZ = dt.timezone(dt.timedelta(hours=-6))  # America/Chicago (CST); only used for display

TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Command and Control", "Exfiltration", "Impact"]
# Techniques the anomaly engine emits (its findings carry IDs only). Wazuh alerts bring their own tactics.
TECH_TACTICS = {
    "T1021": ["Lateral Movement"], "T1210": ["Lateral Movement"], "T1046": ["Discovery"],
    "T1071": ["Command and Control"], "T1071.001": ["Command and Control"], "T1071.004": ["Command and Control"],
    "T1571": ["Command and Control"], "T1573": ["Command and Control"], "T1190": ["Initial Access"],
    "T1200": ["Initial Access"], "T1078": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
    "T1110": ["Credential Access"], "T1098": ["Persistence", "Privilege Escalation"], "T1041": ["Exfiltration"],
    "T1048": ["Exfiltration"], "T1562": ["Defense Evasion"],
}
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
QUIETED = [0]  # FIM alerts dropped by hcms_upgrade_quiet this run


# ---------------------------------------------------------------- input

def env():
    return agentlib.load_env()


def indexer_search(e, q):
    req = urllib.request.Request(e["WAZUH_INDEXER_URL"].rstrip("/") + "/wazuh-alerts-*/_search",
                                 data=json.dumps(q).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " +
                                          base64.b64encode(f'{e["WAZUH_INDEXER_USER"]}:{e["WAZUH_INDEXER_PASS"]}'.encode()).decode()})
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # self-signed, VLAN 99
    return json.load(urllib.request.urlopen(req, timeout=60, context=ctx))


def hcms_upgrade_windows(e):
    """attack-stories 0010: hosts HCMS patched, with the time a file-integrity scan may still report it. For each
    finished, non-dry-run upgrade_apply job: [started_at, finished_at + hours_after] for every device in it, keyed by
    Wazuh agent name (lowercase; agent_names maps HCMS names that differ). Any HCMS failure means no quiet windows."""
    q = CFG.get("hcms_upgrade_quiet") or {}
    url, user, pw = (e.get(k, "") for k in ("HCMS_URL", "HCMS_USER", "HCMS_PASSWORD"))
    if not q.get("enabled") or not (url and user and pw):
        return {}
    try:
        sys.path.insert(0, os.path.join(HERE, "..", "mikrotik-audit", "bin"))
        from hcms_client import Hcms  # noqa: E402
        h = Hcms(url); h.login(user, pw)
        names = {d["id"]: d["name"] for d in h.call("GET", "/api/devices")}
        jobs = h.call("GET", "/api/jobs?limit=200")
    except Exception as x:  # noqa: BLE001 -- quiet windows are an optimisation, never a reason to fail
        print(f"hcms upgrade windows unavailable ({type(x).__name__}); FIM events are not quieted this run", file=sys.stderr)
        return {}
    alias = {k.lower(): v.lower() for k, v in (q.get("agent_names") or {}).items()}
    after = dt.timedelta(hours=float(q.get("hours_after", 13)))
    win = {}
    for j in jobs if isinstance(jobs, list) else []:
        if j.get("kind") != "upgrade_apply" or j.get("dry_run") or j.get("status") not in ("succeeded", "failed"):
            continue
        start, end = parse_ts(j.get("started_at")), parse_ts(j.get("finished_at"))
        if not start or not end:
            continue
        ids = (j.get("payload") or {}).get("device_ids") or ([j["device_id"]] if j.get("device_id") else [])
        for i in ids:
            n = str(names.get(i, "")).lower()
            if n:
                win.setdefault(alias.get(n, n), []).append((start, end + after))
    return win


def upgrade_quiet(s, rule, windows):
    """True for a file-integrity alert under a package path on a host inside one of its HCMS upgrade windows."""
    q = CFG.get("hcms_upgrade_quiet") or {}
    if not windows or str(rule.get("id")) not in q.get("rules", []):
        return False
    path = ((s.get("syscheck") or {}).get("path") or "")
    if not path.startswith(tuple(q.get("path_prefixes", []))):
        return False
    t = parse_ts(s.get("@timestamp"))
    host = str((s.get("agent") or {}).get("name", "")).lower()
    return bool(t) and any(a <= t <= b for a, b in windows.get(host, []))


def indexer_alerts(e, hours, windows=None):
    q = {"size": 3000, "sort": [{"@timestamp": "asc"}],
         "_source": ["@timestamp", "rule.id", "rule.level", "rule.description", "rule.mitre", "rule.groups",
                     "agent.name", "location", "data.srcip", "data.src_ip", "data.dstuser", "data.srcuser",
                     "data.win.system.computer", "data.win.system.eventID", "data.win.eventdata.ipAddress",
                     "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName",
                     "data.win.eventdata.workstationName", "data.mikrotik.object", "data.url", "data.id", "data.npm.host", "syscheck.path",
                     "syscheck.value_name", "data.win.eventdata.serviceName", "data.win.eventdata.imagePath"],
         "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                                       {"range": {"rule.level": {"gte": CFG["min_level"]}}},
                                       {"exists": {"field": "rule.mitre.id"}}]}}}
    hits = indexer_search(e, q)["hits"]["hits"]
    out = []
    for h in hits:
        s = h["_source"]; r = s.get("rule", {}); d = s.get("data", {}) or {}
        w = d.get("win", {}) or {}; ws, wd = w.get("system", {}) or {}, w.get("eventdata", {}) or {}
        if ws.get("computer") in CFG["ignore_test_hosts"] or d.get("dstuser") in CFG["ignore_test_users"] \
                or wd.get("targetUserName") in CFG["ignore_test_users"]:
            continue
        m = r.get("mitre", {}) or {}
        ips = [x for x in [d.get("srcip"), d.get("src_ip"), wd.get("ipAddress")] if x]
        if suppressed(r, ips) or app_quiet(s, r):
            continue
        if upgrade_quiet(s, r, windows):
            QUIETED[0] += 1
            continue
        ov = CFG.get("rule_overrides", {}).get(str(r.get("id")), {})
        out.append({
            "ts": s["@timestamp"], "src": "wazuh", "id": f'wazuh:{h["_id"]}', "rule": r.get("id"), "level": int(ov.get("level", r.get("level", 0))),
            "desc": r.get("description", ""), "techniques": ov.get("techniques", m.get("id", []) or []),
            "tactics": [] if "techniques" in ov else (m.get("tactic", []) or []),
            "tnames": {} if "techniques" in ov else dict(zip(m.get("id", []) or [], m.get("technique", []) or [])),
            "agent": (s.get("agent") or {}).get("name"),
            "ips": ips,
            "outcome": outcome_of(r, d),
            "users": [x for x in [d.get("dstuser"), d.get("srcuser"), wd.get("targetUserName"), wd.get("subjectUserName")] if x],
            "hosts": [x for x in [ws.get("computer"), wd.get("workstationName"), (s.get("agent") or {}).get("name")] if x],
        })
    return out


def outcome_of(rule, data):
    """"blocked" when the event itself shows the attempt failed: the proxy refused or errored it (NPM status in
    blocked_status, e.g. 444 drop, 401, 403, 404) or the rule is a firewall block (blocked_rules). Otherwise ""."""
    status = str(data.get("id", "")) if isinstance(data.get("id"), (str, int)) else ""
    if str(rule.get("id")) in CFG.get("blocked_rules", []):
        return "blocked"
    if data.get("url") and status in CFG.get("blocked_status", []):  # NPM access log (url + status in "id")
        return "blocked"
    return ""


def app_quiet(s, rule):
    """Config "app_quiet": known software on named hosts. An entry drops an alert only when its agent is listed and
    one match has the rule id and every field regex (dotted _source path, whole value, case ignored)."""
    def field(path):
        v = s
        for k in path.split("."):
            v = v.get(k) if isinstance(v, dict) else None
        return v
    agent = (s.get("agent") or {}).get("name")
    for a in CFG.get("app_quiet", []):
        if agent not in a.get("agents", []):
            continue
        for m in a.get("matches", []):
            if str(rule.get("id")) in m["rules"] and m.get("fields") and all(
                    isinstance(field(k), str) and re.fullmatch(x, field(k), re.I) for k, x in m["fields"].items()):
                return True
    return False


def suppressed(rule, ips):
    """Config "suppress": drop alerts already known to be false positives (e.g. Sigma alerts that fired before a
    local filter went in). Every key given in an entry must match: rule (exact id), desc_regex, ip_regex (any IP)."""
    for s in CFG.get("suppress", []):
        if "rule" in s and str(rule.get("id")) != str(s["rule"]):
            continue
        if "desc_regex" in s and not re.search(s["desc_regex"], rule.get("description", "")):
            continue
        if "ip_regex" in s and not any(re.search(s["ip_regex"], str(i)) for i in ips):
            continue
        return True
    return False


def engine_findings(hours):
    out, since = [], dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
    base = CFG["engine_dir"]
    files = [("findings.jsonl", "active")]
    if CFG.get("include_learn_findings"):
        files.append(("learn.jsonl", "learn"))
    for fn, mode in files:
        p = os.path.join(base, fn)
        if not os.path.exists(p):
            continue
        for line in open(p, errors="replace"):
            try:
                f = json.loads(line)["anomaly_engine"]
            except Exception:
                continue
            if f.get("detector") in ("engine_status",):
                continue
            try:
                t = dt.datetime.fromisoformat(f["event_time"])
            except Exception:
                continue
            if t < since:
                continue
            ev, ent = f.get("evidence", {}) or {}, str(f.get("entity", ""))
            ips = [x for x in [ent, ev.get("src"), ev.get("dst"), ev.get("client"), ev.get("srcip")] if x and is_ip(x)]
            users = [x for x in [ev.get("user")] if x]
            sev = f.get("severity", "medium")
            out.append({
                "ts": t.astimezone(dt.timezone.utc).isoformat(), "src": f"engine-{mode}", "rule": f.get("detector"),
                "outcome": "blocked" if f.get("detector") in CFG.get("blocked_detectors", ["dmz_firewall_block"]) else "",
                "id": "engine:" + hashlib.sha1(line.encode()).hexdigest()[:16],
                "level": {"low": 5, "medium": 8, "high": 10, "critical": 12}.get(sev, 8), "desc": f.get("summary", ""),
                "techniques": f.get("attack", []) or [], "tactics": [], "agent": "anomaly-engine",
                "ips": ips, "users": users, "hosts": [],
            })
    return out


# ---------------------------------------------------------------- entities and grouping

def is_ip(x):
    try:
        ipaddress.ip_address(str(x).split("%")[0].replace("::ffff:", ""))
        return True
    except ValueError:
        return False


def norm_entities(e):
    ents = set()
    for ip in e["ips"]:
        ip = str(ip).replace("::ffff:", "")
        if ip in ("-", "::1", "127.0.0.1") or ip in CFG["hub_entities"]:
            continue
        ents.add("ip:" + ip)
    for u in e["users"]:
        u = str(u).split("@")[0].split("\\")[-1].lower()
        if not u or u in ("-",) or u.endswith("$") or u in [x.lower() for x in CFG["hub_entities"]]:
            continue
        ents.add("user:" + u)
    for h in e["hosts"]:
        h = str(h).split(".")[0].lower()
        if h in [x.lower() for x in CFG["hub_entities"]]:
            continue
        ents.add("host:" + h)
    return ents


def tactics_for(e):
    t = set(e["tactics"])
    for tech in e["techniques"]:
        t.update(TECH_TACTICS.get(tech, TECH_TACTICS.get(tech.split(".")[0], [])))
    return t


def group(events):
    parent = list(range(len(events)))
    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]; i = parent[i]
        return i
    by_ent = collections.defaultdict(list)
    for i, e in enumerate(events):
        e["entities"] = sorted(norm_entities(e))
        for x in e["entities"]:
            by_ent[x].append(i)
    for idx in by_ent.values():
        for j in idx[1:]:
            parent[find(j)] = find(idx[0])
    comps = collections.defaultdict(list)
    for i in range(len(events)):
        comps[find(i)].append(events[i])
    return list(comps.values())


def score(evs):
    """Severity comes from Wazuh alerts and active engine findings. Burn-in (engine-learn) findings still join
    events into stories and show their tactics, but on their own a story of them is capped at medium."""
    core = [e for e in evs if e["src"] != "engine-learn"] or evs
    tactics, shown = set(), set()
    for e in evs:
        shown |= tactics_for(e)
    for e in core:
        tactics |= tactics_for(e)
    ordered = [t for t in TACTIC_ORDER if t in tactics]
    max_level = max(e["level"] for e in core)
    key = tactics & set(CFG["key_tactics"])
    # A tactic chain only escalates when it rests on enough evidence: several events, at least one of them
    # noteworthy on its own. Two routine level-5 events on one host (a game's anti-cheat driver install, then a
    # backup's shadow-copy mount 15 h later) span three tactics but are not a critical story.
    n = len(core)
    if max_level >= 12 or (len(ordered) >= 3 and key and n >= 3 and max_level >= 8):
        sev = "critical"
    elif max_level >= 10 or (len(ordered) >= 2 and key and n >= 2 and max_level >= 7):
        sev = "high"
    elif len(ordered) >= 2 or max_level >= 8:
        sev = "medium"
    else:
        sev = "low"
    if all(e["src"] == "engine-learn" for e in evs) and sev in ("high", "critical"):
        sev = "medium"
    # Every event shows a failed attempt (all dropped, refused or blocked): noisy but not a compromise. A single
    # success (a 200 among the probes, an allowed connection, a config change) keeps the full severity.
    if core and all(e.get("outcome") == "blocked" for e in core) and sev in ("high", "critical"):
        sev = "medium"
    return sev, [t for t in TACTIC_ORDER if t in shown], max_level


def tech_detail(evs):
    """Per technique in a story: name, tactics, events, max level, first/last, rules. Feeds the dashboard's chain
    diagram (P13); the page re-places techniques with the official ATT&CK mapping when it has it."""
    d = {}
    for ev in evs:
        techs = ev["techniques"] or ["-"]
        for t in techs:
            x = d.setdefault(t, {"id": t, "name": "", "events": 0, "max_level": 0, "first": ev["ts"], "last": ev["ts"],
                                 "rules": [], "tactics": set(), "sources": set()})
            x["events"] += 1
            x["max_level"] = max(x["max_level"], ev["level"])
            x["first"], x["last"] = min(x["first"], ev["ts"]), max(x["last"], ev["ts"])
            x["name"] = x["name"] or ev.get("tnames", {}).get(t, "")
            if ev["rule"] not in x["rules"]:
                x["rules"].append(ev["rule"])
            mapped = TECH_TACTICS.get(t) or TECH_TACTICS.get(t.split(".")[0])
            x["tactics"].update(mapped or (ev["tactics"] if len(techs) == 1 else ev["tactics"][:1]) or [])
            x["sources"].add(ev["src"])
    out = []
    for x in d.values():
        x["tactics"] = [t for t in TACTIC_ORDER if t in x["tactics"]]
        x["sources"] = sorted(x["sources"])
        x["rules"] = x["rules"][:8]
        out.append(x)
    return sorted(out, key=lambda x: x["first"])


def alert_groups(events, stories, limit=60):
    """The 24 h of ATT&CK-tagged Wazuh alerts grouped by rule, for the dashboard's "ATT&CK alerts" drill-down."""
    by_rule = {}
    story_of = {}
    for s in stories:
        for r in s.get("rules", []):
            story_of.setdefault(r, []).append(s["id"])
    for ev in events:
        if ev["src"] != "wazuh":
            continue
        g = by_rule.setdefault(ev["rule"], {"rule": ev["rule"], "desc": ev["desc"][:160], "level": ev["level"], "count": 0,
                                            "first": ev["ts"], "last": ev["ts"], "techniques": [], "tnames": {},
                                            "tactics": set(), "entities": collections.Counter(), "sample": []})
        g["count"] += 1
        g["first"], g["last"] = min(g["first"], ev["ts"]), max(g["last"], ev["ts"])
        for t in ev["techniques"]:
            if t not in g["techniques"]:
                g["techniques"].append(t)
        g["tnames"].update(ev.get("tnames", {}))
        g["tactics"].update(tactics_for(ev))
        g["entities"].update(ev["entities"])
        if len(g["sample"]) < 10:
            g["sample"].append({"ts": ev["ts"], "entities": ev["entities"][:4]})
    out = []
    for g in by_rule.values():
        g["tactics"] = [t for t in TACTIC_ORDER if t in g["tactics"]]
        g["entities"] = [x for x, _ in g["entities"].most_common(6)]
        g["stories"] = story_of.get(g["rule"], [])[:5]
        out.append(g)
    out.sort(key=lambda g: (-g["level"], -g["count"]))
    return out[:limit]


def parse_ts(ts):
    try:
        return dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def span_text(tss):
    """'Nov 24 04:25-11:58 CST' for a set of event timestamps (display only)."""
    ts = sorted(t.astimezone(TZ) for t in map(parse_ts, tss) if t)
    if not ts:
        return ""
    a, b = ts[0], ts[-1]
    if a.date() == b.date():
        return f"{a:%b %d %H:%M}-{b:%H:%M} CST" if a != b else f"{a:%b %d %H:%M} CST"
    return f"{a:%b %d %H:%M} - {b:%b %d %H:%M} CST"


def story_id(evs):
    first = min(evs, key=lambda e: e["ts"])
    ents = sorted({x for e in evs for x in e["entities"]})
    return hashlib.sha1((first["id"] + "|" + (ents[0] if ents else "")).encode()).hexdigest()[:10]


# ---------------------------------------------------------------- dashboard data (P13)

def hourly_series(e, events_week, days=7):
    """Hourly counts for the dashboard timeline: Wazuh alerts with ATT&CK IDs (indexer date_histogram) and the
    anomaly engine's findings, active and burn-in, over the last `days` days."""
    now = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
    hours = [now - dt.timedelta(hours=h) for h in range(days * 24 - 1, -1, -1)]
    idx = {h.strftime("%Y-%m-%dT%H"): i for i, h in enumerate(hours)}
    out = {"wazuh": [0] * len(hours), "engine-active": [0] * len(hours), "engine-learn": [0] * len(hours)}
    q = {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{days * 24}h"}}},
                                                  {"range": {"rule.level": {"gte": CFG["min_level"]}}},
                                                  {"exists": {"field": "rule.mitre.id"}}],
                                       "must_not": [{"terms": {"data.win.system.computer": CFG["ignore_test_hosts"]}},
                                                    {"terms": {"data.dstuser": CFG["ignore_test_users"]}},
                                                    {"terms": {"data.win.eventdata.targetUserName": CFG["ignore_test_users"]}}]}},
         "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h", "time_zone": "UTC"}}}}
    for b in indexer_search(e, q)["aggregations"]["h"]["buckets"]:
        k = b["key_as_string"][:13]
        if k in idx:
            out["wazuh"][idx[k]] += b["doc_count"]
    for ev in events_week:
        if ev["src"].startswith("engine-"):
            k = ev["ts"][:13]
            if k in idx:
                out[ev["src"]][idx[k]] += 1
    return [h.strftime("%Y-%m-%dT%H:00Z") for h in hours], out


def write_dashboard(e, stories, now, events=()):
    try:
        hours, series = hourly_series(e, engine_findings(7 * 24))
    except Exception as ex:  # the timeline is a nice-to-have; never fail the run over it
        print(f"{now.isoformat(timespec='seconds')} dashboard series failed: {ex}")
        hours, series = [], {}
    slim = [dict(s, timeline=s["timeline"][-15:]) for s in stories[:25]]
    with open(os.path.join(HERE, "attack.json"), "w") as f:
        json.dump({"updated": now.isoformat(timespec="seconds"), "window_hours": CFG["window_hours"],
                   "hours": hours, "series": series, "stories": slim,
                   "alert_groups": alert_groups(list(events), stories)}, f, separators=(",", ":"))


def annotate_isaac(stories):
    """High and critical stories get /isaac's verdict for each external-local address pair (lab-automation-plan
    0034, 0009 decision 13): Ours / Not ours / Can't tell with its evidence, so the report says whether the lab
    itself explains the traffic. Read-only and best effort: a failure here never stops the run."""
    try:
        sys.path.insert(0, os.path.join(HERE, "..", "isaac"))
        import isaac
        nets = isaac.parse_nets(isaac.load_json(isaac.paths()["engine_cfg"], {}))
    except Exception:
        return
    for s in stories:
        if SEV_RANK[s["severity"]] < SEV_RANK["high"]:
            continue
        ips = [x for x in s["entities"] if is_ip(x)]
        ext = [x for x in ips if isaac.classify(x, nets) == "external"]
        loc = [x for x in ips if isaac.classify(x, nets) == "local"]
        out = []
        for a in ext[:2]:
            for b in loc[:2]:
                try:
                    r = isaac.judge(a, b, when=dt.datetime.fromisoformat(s["last"]))
                except Exception:
                    continue
                out.append({"pair": f"{a} -> {b}", "verdict": r["verdict"], "evidence": [x[:160] for x in r["evidence"][:2]]})
        if out:
            s["isaac"] = out


def annotate_acks(stories):
    """Alarm acks from the supervisor (state/acks.json, keyed by story id). pending/active review: still reported
    when the story grows, but never pages (ack_quiet). handled: quiet until an event newer than the ack arrives."""
    for st in stories:
        rec = agentlib.ack_for("attack-stories", st["id"])
        if not rec:
            continue
        st["ack"], st["ack_note"], st["ack_at"] = agentlib.ACK_LABELS[rec["status"]], rec.get("note", ""), rec["at"]
        last, at = agentlib._when(st["last"]), agentlib._when(rec["at"])
        after = bool(last and at and last > at)
        st["ack_quiet"] = rec["status"] != "handled" or not after
        if rec["status"] == "handled" and after:
            st["ack_note"] = f"new activity after it was marked handled at {rec['at']}. " + st["ack_note"]
    return stories


# ---------------------------------------------------------------- report: facts from code, judgement per story

WITHHELD = ("_No model judgement: the local model failed or its text stated facts that are not in this story's data, "
            "so it was withheld. The facts above come straight from the data._")


def cst(ts):
    t = parse_ts(ts)
    return t.astimezone(TZ).strftime("%H:%M") if t else ""


def flags(s):
    out = []
    if s.get("all_blocked"):
        out.append("all attempts blocked")
    if s.get("sources") == ["engine-learn"]:
        out.append("engine burn-in only")
    if s.get("ack"):
        out.append(f"ack: {s['ack']}" + (f" ({s['ack_note']})" if s.get("ack_note") else ""))
    return out


def story_evidence(s, now):
    """What the model sees for one story: that story only, with each event's time also given in CST."""
    keep = ("id", "severity", "tactics", "max_level", "span", "new_span", "events", "new_events", "entities",
            "techniques", "rules", "all_blocked", "sources", "ack", "ack_note", "isaac")
    st = {k: s[k] for k in keep if k in s}
    st["timeline"] = [dict(t, time_cst=cst(t["ts"])) for t in s["timeline"]]
    return {"generated": now.isoformat(timespec="seconds"),
            "engine_mode_note": "Findings marked engine-learn come from the anomaly engine's burn-in (learn-only until "
                                "2026-12-07); weigh them lightly.",
            "story": st}


def facts_block(s, rows=8):
    """The section head, written from the data: the model never restates these."""
    span = f", new {s['new_span']}" if s.get("new_span") else ""
    fl = flags(s)
    head = [f"## {s['id']}: {s['severity']}, {' -> '.join(s['tactics']) or 'no tactic'}",
            f"**From the data:** {s['events']} events ({s['new_events']} new{span}), whole story {s['span']}, "
            f"max level {s['max_level']}; entities {', '.join(s['entities'][:6]) or '-'}"
            + (f"; {'; '.join(fl)}" if fl else "") + "."]
    evs = [t for t in s["timeline"] if t.get("new")] or s["timeline"]
    if evs:
        head += ["", "| Time (CST) | Source | Rule | Lvl | Description |", "|---|---|---|---|---|"]
        for t in evs[-rows:]:
            d = str(t.get("desc", "")).replace("|", "\\|").replace("\n", " ")[:140]
            head.append(f"| {cst(t['ts'])} | {t['src']} | {t['rule']} | {t['level']} | {d} |")
        if len(evs) > rows:
            head.append(f"| | | | | ...and {len(evs) - rows} earlier |")
    return "\n".join(head)


def parse_part(text):
    """llm-report output for one story -> (verdict, body, footer). The footer is llm-report's '_Written by ..._'."""
    body, footer = text, ""
    if "\n---\n" in text:
        body, footer = text.rsplit("\n---\n", 1)
        footer = footer.strip().strip("_").strip()
    lines = body.strip().splitlines()
    idx = [i for i, line in enumerate(lines)
           if line.strip() and not line.strip().startswith("#") and not set(line.strip()) <= set("-=*_ ")]
    if not idx:
        return "", "", footer

    def norm(i):
        t = re.sub(r"^[-*+]\s+", "", lines[i].strip())
        return re.sub(r"^verdict\s*:\s*", "", re.sub(r"[*_>`]", "", t).strip(), flags=re.I).strip()

    # Verdict first (older reports, Grok escalation) or last (explanation first, the admin 2026-12-20).
    pick = idx[0]
    if len(idx) > 1 and not VERDICT_RE.match(norm(idx[0])) and VERDICT_RE.match(norm(idx[-1])):
        pick = idx[-1]
    rest = lines[:pick] + lines[pick + 1:]
    return norm(pick), "\n".join(rest).strip(), footer


VERDICT_RE = re.compile(r"^(nothing actionable\b|needs attention\b)", re.I)


def needs_attention(verdict):
    return not verdict.lower().startswith("nothing actionable")


def assemble(now, judged, unjudged=(), blocked=()):
    """judged: [(story, verdict or None, body, footer)], most severe first. Returns (report text, verdict line,
    flagged stories).
    The verdict line is built here: a failed judgement on a high or critical story counts as needing attention."""
    flagged = []
    for s, verdict, _body, _foot in judged:
        if verdict is None:
            if SEV_RANK[s["severity"]] >= SEV_RANK["high"]:
                flagged.append((s, "no model judgement, see the facts"))
        elif needs_attention(verdict):
            reason = re.sub(r"^needs attention\s*:?\s*", "", verdict, flags=re.I).strip() or "flagged"
            flagged.append((s, reason[:140]))
    line = ("Needs attention: " + "; ".join(f"{s['id']} ({s.get('new_span') or s['span']}): {r}" for s, r in flagged)
            if flagged else "Nothing actionable")
    parts = [f"# Attacker stories, {now:%b %d %H:%M} CST", "", line]
    for s, verdict, body, footer in judged:
        parts += ["", facts_block(s), ""]
        if verdict is None:
            parts.append(WITHHELD)
        else:
            parts += [body or "_(no detail)_", "", f"**Verdict:** {verdict}"]   # explanation first, verdict last
        if footer:
            parts += ["", f"_{footer}_"]
    for s in unjudged:
        parts += ["", facts_block(s), "", "_Not judged this run (over the per-run story cap or time budget)._"]
    if blocked:
        parts += ["", "## Blocked only (not judged)",
                  "_Every event in these was refused or dropped, so they are not judged and never flag (config "
                  "judge_blocked, or stories.py --judge-blocked for one run, turns judging back on)._", ""]
        parts += [f"- {s['id']}: {s['severity']}, {' -> '.join(s['tactics']) or 'no tactic'}, {s['events']} events, "
                  f"{s.get('new_span') or s['span']}, {', '.join(s['entities'][:3]) or '-'}" for s in blocked]
    return "\n".join(parts).rstrip() + "\n", line, [st for st, _r in flagged]


def judge(s, now, parts_dir):
    """One story through llm-report (fact-checked). Returns (verdict, body, footer) or (None, '', '')."""
    tmp = os.environ.get("RUN_TMP") or tempfile.gettempdir()
    ev_p = os.path.join(tmp, f"attack-story-{s['id']}-{now:%Y%m%d%H%M}.json")
    with open(ev_p, "w") as f:
        json.dump(story_evidence(s, now), f, indent=1)
    part = os.path.join(parts_dir, f"stories-{now:%Y%m%d-%H%M}-{s['id']}.md")
    run_env = dict(os.environ)
    if SEV_RANK[s["severity"]] < SEV_RANK["high"]:
        run_env["LLM_MODE"] = "local"        # P12: Grok only for high and critical stories
    cmd = [CFG["llm_report"], "--input", ev_p, "--report", part, "--check-facts",
           "--task", "Judge this one attacker story per AGENTS.md.", "--ok-verdict", "Nothing actionable",
           "--verdict-last"]
    if CFG.get("llm_think"):
        cmd += ["--think", str(CFG["llm_think"])]
    try:
        rc = subprocess.run(cmd, cwd=HERE, env=run_env, timeout=CFG.get("story_timeout_seconds", 900)).returncode
    except subprocess.TimeoutExpired:
        rc = -1
    if rc != 0 or not os.path.exists(part) or not os.path.getsize(part):
        return None, "", ""
    return parse_part(open(part, errors="replace").read())


def prune_parts(parts_dir, days=8):
    cutoff = dt.datetime.now().timestamp() - days * 86400
    for root, _dirs, files in os.walk(parts_dir):
        for fn in files:
            p = os.path.join(root, fn)
            if os.path.getmtime(p) < cutoff:
                os.remove(p)


def verdict_for(line, ids):
    """The verdict line cut down to the stories in ids ("Needs attention: <id> (<span>): <reason>; ...")."""
    head = "Needs attention: "
    if not line.startswith(head):
        return line
    kept = [p for p in re.split(r"; (?=[0-9a-f]{6,} \()", line[len(head):]) if p.split(" ", 1)[0] in ids]
    return head + "; ".join(kept) if kept else "Nothing actionable"


def write_report(new, now, judge_blocked=None):
    """Judge each new or grown story on its own, within the per-run cap and time budget, and write the report.
    Stories where every attempt was blocked are only listed, never judged or flagged, unless judge_blocked."""
    if judge_blocked is None:
        judge_blocked = CFG.get("judge_blocked", False)
    blocked = [] if judge_blocked else [s for s in new if s.get("all_blocked")]
    new = [s for s in new if s not in blocked]
    parts_dir = os.path.join(HERE, "reports", ".parts")
    os.makedirs(parts_dir, exist_ok=True)
    prune_parts(parts_dir)
    budget = CFG.get("judge_budget_seconds", 1500)
    t0 = dt.datetime.now().timestamp()
    judged, unjudged = [], []
    for i, s in enumerate(new):
        if i >= CFG["max_stories_in_report"] or dt.datetime.now().timestamp() - t0 > budget:
            unjudged.append(s)
            continue
        judged.append((s, *judge(s, now, parts_dir)))
        sys.stdout.flush()
    text, verdict, flagged = assemble(now, judged, unjudged, blocked)
    report = os.path.join(HERE, "reports", f"stories-{now:%Y%m%d-%H%M}.md")
    with open(report, "w") as f:
        f.write(text)
    return report, verdict, flagged


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="build stories and print them; no LLM, no state change")
    ap.add_argument("--hours", type=int, default=CFG["window_hours"])
    ap.add_argument("--judge-blocked", action="store_true", help="judge all-blocked stories too, this run only")
    a = ap.parse_args()
    e = env()
    events = indexer_alerts(e, a.hours, hcms_upgrade_windows(e)) + engine_findings(a.hours)
    if QUIETED[0]:
        print(f"quieted {QUIETED[0]} file-integrity alerts inside HCMS upgrade windows (attack-stories 0010)", file=sys.stderr)
    state_p = os.path.join(HERE, "state.json")
    state = json.load(open(state_p)) if os.path.exists(state_p) else {}
    # Event fingerprints (wazuh:<doc id>, engine:<line hash>) already judged in an earlier run, with the event time and
    # the story id they were judged under. Escalation is decided on these, not on story ids: a story's id changes when
    # older events join its group, and on 2026-11-25 that re-paged an already-alerted set of config changes (b3f705dcee).
    first_run = "_seen" not in state
    seen = state.get("_seen", {})
    stories, groups, used = [], {}, set()
    for evs in group(events):
        evs.sort(key=lambda x: x["ts"])
        sev, tactics, max_level = score(evs)
        if len(evs) < CFG["min_events"] and max_level < CFG["single_event_level"]:
            continue
        ents = collections.Counter(x for ev in evs for x in ev["entities"])
        # stable id: keep the id these events were judged under before, if any
        prior = collections.Counter(seen[ev["id"]][1] for ev in evs if ev["id"] in seen)
        sid = next((i for i, _ in prior.most_common() if i not in used), None) or story_id(evs)
        used.add(sid)
        groups[sid] = evs
        fresh = [ev for ev in evs if ev["id"] not in seen]
        stories.append({
            "id": sid, "severity": sev, "tactics": tactics, "max_level": max_level,
            "first": evs[0]["ts"], "last": evs[-1]["ts"], "events": len(evs),
            "new_events": len(fresh), "new_span": span_text(ev["ts"] for ev in fresh), "span": span_text(ev["ts"] for ev in evs),
            "entities": [x for x, _ in ents.most_common(8)],
            "techniques": sorted({t for ev in evs for t in ev["techniques"]}),
            "sources": sorted({ev["src"] for ev in evs}),
            "rules": sorted({str(ev["rule"]) for ev in evs}),
            "all_blocked": all(ev.get("outcome") == "blocked" for ev in evs),
            "tech_detail": tech_detail(evs),
            "timeline": [{"ts": ev["ts"], "src": ev["src"], "rule": ev["rule"], "level": ev["level"],
                          "desc": ev["desc"][:200], "techniques": ev["techniques"], "entities": ev["entities"][:4],
                          "outcome": ev.get("outcome", ""), "new": ev["id"] not in seen}
                         for ev in evs[-CFG["max_timeline"]:]],
        })
    stories.sort(key=lambda s: (-SEV_RANK[s["severity"]], -s["max_level"], s["first"]))
    annotate_acks(stories)
    annotate_isaac(stories)
    def escalated(s):
        """Report a story only when it holds events never judged before AND it is new or got worse because of them:
        a higher max level or a tactic the already-judged events didn't have. A regrouping of old events (new story
        id, nothing new) never reports; more events of the same kind (e.g. more of the admin's own config changes) only
        update the state."""
        if first_run:  # migration from the per-story state (before 2026-11-26)
            old = state.get(s["id"])
            if old is None:
                return True
            if isinstance(old, int):
                return old < s["events"]
            return s["max_level"] > old.get("max_level", 0) or not set(s["tactics"]) <= set(old.get("tactics", []))
        evs = groups[s["id"]]
        if not any(ev["id"] not in seen for ev in evs):
            return False
        known = [ev for ev in evs if ev["id"] in seen]
        if not known:
            return True
        _, k_tactics, k_level = score(known)
        return s["max_level"] > k_level or not set(s["tactics"]) <= set(k_tactics)

    def save_state():
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CFG.get("seen_days", 8))
        for sid, evs in groups.items():
            for ev in evs:
                seen[ev["id"]] = [ev["ts"], sid]
        kept = {k: v for k, v in seen.items() if (parse_ts(v[0]) or cutoff) >= cutoff}
        out = {s["id"]: {"events": s["events"], "max_level": s["max_level"], "tactics": s["tactics"]} for s in stories}
        out["_seen"] = kept
        tmp = state_p + ".tmp"
        json.dump(out, open(tmp, "w"), separators=(",", ":"))
        os.replace(tmp, state_p)
    new = [s for s in stories if escalated(s) and not (s.get("ack") == "handled" and s.get("ack_quiet"))]
    new_span = (span_text(ev["ts"] for s in new for ev in groups[s["id"]] if ev["id"] not in seen)
                or span_text(ev["ts"] for s in new for ev in groups[s["id"]]))
    now = dt.datetime.now(TZ)
    if a.dry_run:
        print(json.dumps({"events": len(events), "stories": len(stories), "new_or_grown": len(new), "seen_fingerprints": len(seen),
                          "first_run": first_run, "would_report": [s["id"] for s in new],
                          "top": [{k: s[k] for k in ("id", "severity", "tactics", "events", "new_events", "span", "entities", "max_level")} for s in stories[:10]]},
                         indent=1))
        return
    # every current story, for the dashboard and the digest
    with open(os.path.join(HERE, "stories.jsonl"), "w") as f:
        for s in stories:
            f.write(json.dumps(dict(s, updated=now.isoformat(timespec="seconds"), new=(s in new)), separators=(",", ":")) + "\n")
    write_dashboard(e, stories, now, events)
    os.makedirs(os.path.join(HERE, "reports"), exist_ok=True)
    if not new:
        print(f"{now.isoformat(timespec='seconds')} events={len(events)} stories={len(stories)} new=0 (no report)")
        save_state()
        return
    worst = max(SEV_RANK[s["severity"]] for s in new)
    unacked = [s for s in new if not s.get("ack_quiet")]
    # agent-box-platform 0019: the facts of every new story go out now, every 5 minutes, before and apart from judging
    # (judging takes minutes and a stuck model must not hold an alarm back). facts.json remembers what was posted so
    # a story that is only growing is not posted again; it is posted again when its severity rises.
    floor = SEV_RANK.get(CFG.get("governance_notify_min", "low"), 0)
    stale = CFG.get("governance_stale_minutes", 180)
    facts_p = os.path.join(HERE, "facts.json")
    import fcntl
    fl = open(os.path.join(HERE, "facts.lock"), "w")
    fcntl.flock(fl, fcntl.LOCK_EX)               # two overlapping runs never post the same facts twice
    try:
        facts = json.load(open(facts_p))
    except (OSError, ValueError):
        facts = {}
    f_ev, f_sid = facts.setdefault("ev", {}), facts.setdefault("sid", {})
    def newest_age(s):
        fresh_ts = [parse_ts(ev["ts"]) for ev in groups[s["id"]] if ev["id"] not in seen] or [parse_ts(ev["ts"]) for ev in groups[s["id"]]]
        fresh_ts = [t for t in fresh_ts if t]
        return int((now - max(fresh_ts)).total_seconds() // 60) if fresh_ts else 0
    notify, covered = [], []
    for st in new:
        if SEV_RANK[st["severity"]] < floor or st.get("ack_quiet"):
            continue
        if all(ev["id"] in f_ev for ev in groups[st["id"]]):
            continue                                   # nothing in it that was not posted before
        covered.append(st)
        if st["id"] in f_sid and SEV_RANK[st["severity"]] <= f_sid[st["id"]]:
            continue                                   # a known story that only grew: the judgement covers it
        age = newest_age(st)
        notify.append({"id": st["id"], "severity": st["severity"], "span": st.get("new_span") or st["span"], "events": st["events"],
                       "tactics": st["tactics"][:3], "entities": st["entities"][:2], "age_min": age, "late": age > stale})
    facts_posted = False
    if notify:
        try:
            import notify as _notify
            facts_posted = bool(_notify.post_facts(notify, now.strftime("%b %d %H:%M %Z")))
        except Exception as ex:   # never let a post problem stop the report; notify.py retries with the story lines
            print(f"facts post failed: {ex}", flush=True)
    if facts_posted or (covered and not notify):
        for st in covered:
            f_sid[st["id"]] = max(f_sid.get(st["id"], -1), SEV_RANK[st["severity"]])
            for ev in groups[st["id"]]:
                f_ev[ev["id"]] = ev["ts"]
        cut = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CFG.get("seen_days", 8))
        facts["ev"] = {k: v for k, v in f_ev.items() if (parse_ts(v) or cut) >= cut}
        tmp = facts_p + ".tmp"
        json.dump(facts, open(tmp, "w"), separators=(",", ":"))
        os.replace(tmp, facts_p)
    fl.close()
    # Judging runs hourly (or at once for a new high/critical story), under its own lock, so a long judge never
    # delays the 5-minute detection runs; the events stay unjudged until then.
    judged_p = os.path.join(HERE, "judged_at.json")
    try:
        last_judged = dt.datetime.fromisoformat(json.load(open(judged_p))["at"])
    except (OSError, ValueError, KeyError):
        last_judged = None
    interval = CFG.get("judge_interval_minutes", 60)
    urgent = any(SEV_RANK[st["severity"]] >= SEV_RANK["high"] and not st.get("ack_quiet") for st in new)
    due = first_run or last_judged is None or urgent or (now - last_judged).total_seconds() >= interval * 60 - 120
    jl = open(os.path.join(HERE, "judge.lock"), "w")
    try:
        fcntl.flock(jl, fcntl.LOCK_EX | fcntl.LOCK_NB)
        got_lock = True
    except OSError:
        got_lock = False
    if not (due and got_lock):
        print(f"{now.isoformat(timespec='seconds')} events={len(events)} stories={len(stories)} new={len(new)} facts_posted={facts_posted} "
              f"judging {'busy' if due else 'not due until ' + str((last_judged + dt.timedelta(minutes=interval)).strftime('%H:%M')) if last_judged else 'later'}",
              flush=True)
        return
    try:
        os.remove(os.path.join(HERE, "last_status.json"))
    except OSError:
        pass
    report, verdict, flagged = write_report(new, now, judge_blocked=a.judge_blocked or None)
    save_state()
    json.dump({"at": dt.datetime.now(TZ).isoformat(timespec="seconds")}, open(judged_p, "w"))
    # P12: high/critical + flagged -> Discord through the Kuma push monitor (run.sh reads this file)
    # page only when a story the judgement flagged is itself high or critical and not acked as under review
    annotate_acks(new)   # judging takes minutes; honour acks made while it ran (flagged stories are among new)
    alert_ids = [st["id"] for st in flagged if SEV_RANK[st["severity"]] >= SEV_RANK["high"] and not st.get("ack_quiet")]
    alert = bool(alert_ids)
    # agent-box-platform 0018/0019: the notify list and facts_posted were fixed before judging (above)
    # agent-box-platform 0020: the follow-up names only stories at or above the floor (the report keeps all of them)
    posted = {st["id"] for st in new if SEV_RANK[st["severity"]] >= floor and not st.get("ack_quiet")}
    with open(os.path.join(HERE, "last_status.json"), "w") as f:
        json.dump({"time": now.isoformat(timespec="seconds"), "alert": alert, "verdict": verdict_for(verdict, posted)[:300], "report": report,
                   "worst": [k for k, v in SEV_RANK.items() if v == worst][0], "new": len(new), "stories": len(stories),
                   "ids": [s["id"] for s in (unacked or new)][:3], "alert_ids": alert_ids, "notify": notify, "facts_posted": facts_posted,
                   "judged": [st["id"] for st in new if st["id"] in posted],
                   "events_span": new_span}, f)
    print(f"{now.isoformat(timespec='seconds')} events={len(events)} stories={len(stories)} new={len(new)} worst={[k for k, v in SEV_RANK.items() if v == worst][0]} alert={alert} report={report}", flush=True)


if __name__ == "__main__":
    main()
