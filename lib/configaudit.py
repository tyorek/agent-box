#!/usr/bin/env python3
"""configaudit -- shared engine of the hcms-*-audit agents (lab-automation-plan 0002, 0020).

Asks HCMS which devices have a newest backup that is not the approved baseline, reads HCMS's own
diff triage for each, and writes the model input. Learn-only: it makes GET requests and nothing
else, so it cannot approve a baseline. Settings in agent.env: HCMS_AGENT_TOKEN, HCMS_URL.

    configaudit.py collect GROUP INPUT EXTERNAL FACTS NEWSTATE   prints the number of new items
"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import agentlib  # noqa: E402

GROUPS = {"dc": ("ad_dc",), "dns": ("technitium", "unbound"), "linux": ("linux", "proxmox")}
STATE = "state/reported.json"
MAX_FILES, MAX_LINES, MAX_LINE = 20, 3, 200
ORDER = {"security": 0, "unclassified": 1, "config": 2, "volatile": 3}


def get(base, token, path):
    req = urllib.request.Request(base.rstrip("/") + path, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def files_of(report, with_lines, include_volatile=False, max_files=MAX_FILES):
    """The files that matter, worst first. By default volatile ones are only counted;
    pass include_volatile=True so an approver can verify volatile paths and notes too."""
    rows = [f for f in report.get("files") or []
            if include_volatile or f.get("category") != "volatile"]
    rows.sort(key=lambda f: (ORDER.get(f.get("category"), 1), f.get("path", "")))
    out = []
    for f in rows[:max_files]:
        item = {k: f[k] for k in ("path", "change", "category", "note") if f.get(k)}
        if with_lines and f.get("examples"):
            item["examples"] = {name: [str(line)[:MAX_LINE] for line in lines[:MAX_LINES]]
                                for name, lines in f["examples"].items()}
        out.append(item)
    return out, max(0, len(rows) - max_files)


def collect(group, base, token, seen):
    """(items new since the last report, state to save once the report exists)."""
    items, state = [], {}
    for dev in get(base, token, "/api/baselines/pending"):
        if dev.get("device_type") not in GROUPS[group]:
            continue
        name = dev["device_name"]
        try:
            report = get(base, token, f"/api/backups/{dev['candidate_backup_id']}/triage")
        except (urllib.error.URLError, OSError, ValueError) as e:
            items.append({"device": name, "error": f"HCMS triage failed: {e}"})
            continue
        state[name] = report.get("triage_hash", "")
        if state[name] and seen.get(name) == state[name]:
            continue
        files, more = files_of(report, True)
        items.append({"device": name, "type": dev["device_type"], "backup_version": dev.get("candidate_version"),
                      "baseline_version": dev.get("baseline_version"), "hcms_verdict": report.get("verdict"),
                      "hcms_reason": report.get("reason"), "counts": report.get("counts"),
                      "files": files, "files_not_listed": more})
    return items, state


def without_lines(items):
    """What an external backup model may see: paths and categories, never changed lines."""
    return [{**i, "files": [{k: v for k, v in f.items() if k != "examples"} for f in i.get("files", [])]}
            for i in items]


def facts(items):
    """The part of the report written by code, so it is right whatever the model says."""
    out = ["## HCMS triage (from HCMS, not the model)", ""]
    for i in items:
        if "error" in i:
            out.append(f"- {i['device']}: {i['error']}")
            continue
        out.append(f"- {i['device']} v{i['backup_version']} vs baseline v{i['baseline_version']}: "
                   f"{i['hcms_verdict']} ({i['hcms_reason']})")
        out += [f"  - {f.get('category')}: {f.get('path')} ({f.get('change')})" for f in i["files"]]
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) != 7 or argv[1] != "collect" or argv[2] not in GROUPS:
        print(__doc__.strip()); return 2
    group, input_path, external_path, facts_path, state_path = argv[2:]
    cfg = agentlib.load_env(keys=("HCMS_AGENT_TOKEN", "HCMS_URL"))
    if not cfg.get("HCMS_AGENT_TOKEN"):
        print("HCMS_AGENT_TOKEN is not set in agent.env", file=sys.stderr); return 1
    try:
        with open(STATE) as f:
            seen = json.load(f)
    except (OSError, ValueError):
        seen = {}
    try:
        items, state = collect(group, cfg.get("HCMS_URL") or "http://192.168.99.12:8741",
                               cfg["HCMS_AGENT_TOKEN"], seen)
    except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
        print(f"cannot read HCMS: {e}", file=sys.stderr); return 1
    for path, text in ((input_path, json.dumps(items, indent=1)),
                       (external_path, json.dumps(without_lines(items), indent=1)),
                       (facts_path, facts(items)), (state_path, json.dumps(state))):
        with open(path, "w") as f:
            f.write(text)
    print(len(items))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
