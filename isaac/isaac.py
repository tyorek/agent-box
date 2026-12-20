#!/usr/bin/env python3
"""isaac -- "was this us?" for an address pair (lab-automation-plan 0005, 0007).

    isaac.py SRC DST [--time ISO] [--port N] [--json]

Classifies both addresses (local or external, from the anomaly engine's nets), looks for a recorded
reason (change-window.tsv row, declared maintenance, an agent's cron slot from agents.json) and for
anomaly-engine findings on the pair, and answers Ours / Not ours / Can't tell with the evidence.
Regularity alone never clears a pair (0005). Read-only: it writes no ack, no rule and no config.
Stdlib only; no model is called.
"""
import argparse, csv, datetime as dt, ipaddress, json, os, sys
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def paths(root=ROOT):
    e = os.environ.get
    return {
        "agents": e("ISAAC_AGENTS", os.path.join(root, "agents.json")),
        "engine_cfg": e("ISAAC_ENGINE_CONFIG", os.path.join(root, "anomaly-engine", "config.json")),
        "findings": e("ISAAC_FINDINGS", os.path.join(root, "anomaly-engine", "findings.jsonl")),
        "window": e("ISAAC_CHANGE_WINDOW", os.path.join(root, "state", "change-window.tsv")),
        "cfg": e("ISAAC_CONFIG", os.path.join(HERE, "config.json")),
    }


# ---------------------------------------------------------------- addresses

def parse_nets(engine_cfg):
    n = engine_cfg.get("nets", {})
    return [ipaddress.ip_network(x) for k in ("dmz", "internal", "iot") for x in n.get(k, [])]


def classify(addr, nets):
    """local | external | special (link-local, multicast, loopback, unparsable)"""
    try:
        a = ipaddress.ip_address(str(addr).strip())
    except ValueError:
        return "special"
    if a.is_multicast or a.is_link_local or a.is_loopback or a.is_unspecified:
        return "special"
    if any(a in n for n in nets if n.version == a.version):
        return "local"
    return "special" if (a.is_private or a.is_reserved) else "external"


def in_list(addr, items):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for x in items:
        try:
            if a in ipaddress.ip_network(x, strict=False):
                return True
        except ValueError:
            pass
    return False


# ---------------------------------------------------------------- cron (agents.json schedules)

def _field(spec, value, lo, hi):
    for part in spec.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            step = int(s)
        if part in ("*", ""):
            a, b = lo, hi
        elif "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
        else:
            a = b = int(part)
            if step != 1:
                b = hi
        if a <= value <= b and (value - a) % step == 0:
            return True
    return False


def cron_match(expr, t):
    m, h, dom, mon, dow = expr.split()
    wd = (t.weekday() + 1) % 7          # cron: 0 = Sunday
    return (_field(m, t.minute, 0, 59) and _field(h, t.hour, 0, 23) and _field(dom, t.day, 1, 31)
            and _field(mon, t.month, 1, 12) and (_field(dow, wd, 0, 6) or (wd == 0 and _field(dow, 7, 0, 7))))


def agent_slot(agents, t, minutes):
    """Name of an agent whose cron slot began within `minutes` before t, else None."""
    for name, a in sorted(agents.get("agents", {}).items()):
        sched = a.get("schedule")
        if not sched or "/" in sched.split()[0] or "*" in sched.split()[0]:
            continue            # runs every few minutes would explain any pair at any time
        for back in range(minutes + 1):
            s = (t - dt.timedelta(minutes=back)).replace(second=0, microsecond=0)
            try:
                if cron_match(sched, s):
                    return name
            except ValueError:
                break
    return None


# ---------------------------------------------------------------- recorded reasons

def hours_ok(spec, t):
    """'03:30-05:25' (wraps midnight) or None for always."""
    if not spec:
        return True
    a, b = spec.split("-")
    cur = t.hour * 60 + t.minute
    s = int(a[:2]) * 60 + int(a[3:])
    e = int(b[:2]) * 60 + int(b[3:])
    return s <= cur <= e if s <= e else (cur >= s or cur <= e)


def declared_maintenance(cfg, agents, src, dst, port, t):
    for m in cfg.get("maintenance", []):
        if (in_list(src, m.get("src", [])) or "any_local" in m.get("src", [])) and in_list(dst, m.get("dst", [])) \
                and (not m.get("ports") or port in m["ports"]) and hours_ok(m.get("hours"), t):
            return f"declared maintenance: {m['what']} ({m.get('ref', 'config')})"
    # a lab agent's own run: the agent box talking out inside the cron slot's window
    box = cfg.get("agent_box", [])
    if box and (in_list(src, box) or in_list(dst, box)):
        name = agent_slot(agents, t, int(cfg.get("agent_window_min", 30)))
        if name:
            return f"agent run: {name} cron slot began within {cfg.get('agent_window_min', 30)} min (agents.json)"
    return None


def known_good(cfg, src, dst):
    """An address the admin confirmed is his own (config known_good): recorded reason for any pair that touches it."""
    for k in cfg.get("known_good", []):
        for ip in (src, dst):
            if in_list(ip, [k.get("addr", "")]):
                return f"known-good address {ip}: {k.get('what', 'confirmed by the admin')} ({k.get('ref', 'config')})"
    return None


def parse_local(s, tz):
    return dt.datetime.strptime(s.strip(), "%Y-%m-%d %H:%M").replace(tzinfo=tz)


def change_window(path, cfg, src, dst, t, tz):
    """A change-window.tsv row covering t that names a host the pair touches (0007, 0009 decision 18)."""
    names = {}
    for host, v in cfg.get("hosts", {}).items():
        for ip in v.get("ips", []):
            names.setdefault(ip, []).append(v.get("aliases", []) + [host])
    try:
        rows = list(csv.DictReader(open(path, newline=""), delimiter="\t"))
    except OSError:
        return None
    for r in rows:
        try:
            if not (parse_local(r["start"], tz) <= t <= parse_local(r["end"], tz)):
                continue
        except (KeyError, ValueError):
            continue
        text = (r.get("hosts", "") + " " + r.get("what", "")).lower()
        for ip in (src, dst):
            for aliases in names.get(ip, []):
                if any(a.lower() in text for a in aliases):
                    return f"change window: {r['who']} {r['start']}-{r['end']} on {r['hosts']}: {r['what'][:90]} ({r.get('ref', '')})"
    return None


# ---------------------------------------------------------------- engine findings

def pair_findings(path, src, dst, t, tz, back_h=24, fwd_h=1):
    out = []
    try:
        lines = open(path)
    except OSError:
        return out
    for line in lines:
        try:
            f = json.loads(line)["anomaly_engine"]
            et = dt.datetime.fromisoformat(f["event_time"])
        except (ValueError, KeyError, TypeError):
            continue
        if not (t - dt.timedelta(hours=back_h) <= et <= t + dt.timedelta(hours=fwd_h)):
            continue
        ev = f.get("evidence", {})
        pair = {src, dst}
        actor = {f.get("entity"), ev.get("src")} & pair      # the finding must be about one of ours...
        if actor and (not ev.get("dst") or ev["dst"] in pair):   # ...and not about someone else's traffic
            out.append(f)
    return out


# ---------------------------------------------------------------- verdict

def judge(src, dst, port=None, when=None, root=ROOT):
    p = paths(root)
    ecfg, cfg, agents = load_json(p["engine_cfg"], {}), load_json(p["cfg"], {}), load_json(p["agents"], {})
    tz = ZoneInfo(ecfg.get("timezone", "America/Chicago"))
    t = when.astimezone(tz) if when else dt.datetime.now(tz)
    nets = parse_nets(ecfg)
    ca, cb = classify(src, nets), classify(dst, nets)
    kind = "local pair" if ca == cb == "local" else "external pair" if "external" in (ca, cb) else "special address"
    why = []
    recorded = change_window(p["window"], cfg, src, dst, t, tz) if ca == "local" else None
    maint = declared_maintenance(cfg, agents, src, dst, port, t) if kind == "local pair" else None
    known = known_good(cfg, src, dst)
    for r in (recorded, maint, known):
        if r:
            why.append(r)
    found = pair_findings(p["findings"], src, dst, t, tz)
    bad = [f for f in found if f.get("attack") and SEV.get(f.get("severity"), 0) >= SEV["high"]]
    for f in found:
        why.append(f"finding [{f.get('severity')}] {f.get('detector')}: {f.get('summary', '')[:110]} ({f.get('event_time')})")
    if kind == "special address":
        verdict = "Can't tell"
        why.insert(0, "an endpoint is link-local, multicast, loopback or unparsable; nothing to correlate")
    elif (recorded or maint or known) and not bad:
        verdict = "Ours"
    elif (recorded or maint or known) and bad:
        verdict = "Can't tell"
        why.insert(0, "a recorded reason exists but a high or critical attack finding also names this pair")
    elif bad:
        verdict = "Not ours"
    else:
        verdict = "Can't tell"
        why.insert(0, "no recorded reason and no high or critical finding; regularity alone never clears a pair")
    exact = bool(maint and maint.startswith("declared maintenance:")) and not bad and not found
    return {"verdict": verdict, "kind": kind, "auto_ack": verdict == "Ours" and exact, "src": src, "dst": dst, "port": port,
            "time": t.isoformat(timespec="minutes"), "evidence": why, "findings": len(found)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="was this us? (lab-automation-plan 0005/0007)")
    ap.add_argument("src"); ap.add_argument("dst")
    ap.add_argument("--time", help="ISO time of the alarm (default now)")
    ap.add_argument("--port", type=int)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--context", action="store_true", help="for an external pair: add GeoIP (Wazuh indexer) and NPM exposure")
    ap.add_argument("--npm-log", action="append", default=[], help="NPM access log path or glob (repeatable)")
    ap.add_argument("--propose", metavar="DIR", help="for Not ours with an external source: write Suricata and Wazuh rule proposals into DIR")
    ap.add_argument("--ack", nargs=2, metavar=("AGENT", "ALARM_ID"),
                    help="write the verdict to the ack store: handled only for an exact declared-maintenance match (0008 decision 17), else nothing")
    a = ap.parse_args(argv)
    when = dt.datetime.fromisoformat(a.time) if a.time else None
    if when and when.tzinfo is None:
        when = when.replace(tzinfo=ZoneInfo(load_json(paths()["engine_cfg"], {}).get("timezone", "America/Chicago")))
    r = judge(a.src, a.dst, a.port, when)
    ext = next((x for x in (a.src, a.dst) if classify(x, parse_nets(load_json(paths()["engine_cfg"], {}))) == "external"), None)
    if ext and (a.context or a.propose):
        sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(ROOT, "lib"))
        import external
        if a.context:
            try:
                import agentlib; env = agentlib.load_env()
            except Exception:
                env = {}
            r["geo"] = external.geo(ext, env)
            nc = load_json(paths()["cfg"], {}).get("npm_ssh")
            r["npm"] = external.npm_exposure(ext, a.npm_log) if (a.npm_log or not nc) else external.npm_exposure_ssh(ext, nc)
        if a.propose and r["verdict"] == "Not ours":
            fnd = next((f for f in pair_findings(paths()["findings"], a.src, a.dst, when or dt.datetime.now(dt.timezone.utc),
                                                 ZoneInfo("UTC")) if SEV.get(f.get("severity"), 0) >= SEV["high"]), {})
            suri, wz, notes = external.propose(ext, fnd)
            os.makedirs(a.propose, exist_ok=True)
            fn = os.path.join(a.propose, f"{dt.date.today()}-{ext.replace(':', '_')}.md")
            import ruletest
            r["rules"] = ruletest.process(suri, wz, ext, load_json(paths()["cfg"], {}))
            status = "\n".join(f"- {k}: {v['status']}" for k, v in r["rules"].items())
            open(fn, "w").write(f"# isaac proposal for {ext}\n\n```\n{suri}\n```\n\n```xml\n{wz}\n```\n\n{notes}\n\nRule checks (0008 decision 14):\n{status}\n")
            r["proposal"] = fn
    if a.ack:
        r["acked"] = False
        if r["auto_ack"]:
            sys.path.insert(0, os.path.join(ROOT, "lib"))
            import agentlib
            agentlib.ack_set(a.ack[0], a.ack[1], "handled", "isaac: " + r["evidence"][0], by="isaac")
            r["acked"] = True
    if a.json:
        print(json.dumps(r))
    else:
        print(f"{r['verdict']}: {r['src']} -> {r['dst']}{':' + str(r['port']) if r['port'] else ''} ({r['kind']}) at {r['time']}")
        for e in r["evidence"]:
            print("  - " + e)
        for k in ("geo", "npm", "proposal", "rules"):
            if k in r:
                print(f"  {k}: {r[k]}")
    return {"Ours": 0, "Not ours": 2}.get(r["verdict"], 1)


if __name__ == "__main__":
    sys.exit(main())
