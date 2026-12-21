#!/usr/bin/env python3
"""supervisor/hcms_auto_triage.py -- HCMS auto-triage hook on the agent box (lab-automation-plan 0040).

Reached only through the forced command bin/isaac-button from CT 120 (restricted key, from 192.168.99.12):
  auto-ana DEVICE HOURS KEY     failed HCMS job: /ana read-only RCA (--diagnose-only --no-save) on Qwen4
  auto-isaac DEVICE BACKUP KEY  flagged pending baseline or compliance drift: /isaac backup scan WITHOUT --approve
Approval first: neither route approves a baseline or applies a fix. The investigation and its proposed fix are
queued as a 'triage' item in Supervisor Approvals (same record shape as kuma_webhook's queue_triage_approval;
approving a triage item only records the admin's decision). A pending item with the same hcms:<route>:<KEY> path is
not queued twice. KEY dryrun-<...> runs the investigation but queues nothing (verification).
Prints one JSON line.
"""
import datetime as dt
import fcntl
import glob
import json
import os
import re
import secrets
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
AGENTS = os.path.dirname(HERE)
APPROVALS = os.environ.get("SUPERVISOR_APPROVALS", os.path.join(HERE, "approvals"))
TIMEOUT = 240
DEV = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
BACKUP = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
KEY = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")


def _run(argv):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
    text = (p.stdout or "").strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    for line in reversed(text.splitlines()):
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            continue
    return {"error": f"no JSON (exit {p.returncode})"}


def investigate_ana(device, hours, run=_run):
    q = (f"HCMS job failure on {device}: analyse recent failures, errors, or config drift and propose a concrete "
         "solution. Do not apply anything.")
    res = run(["python3", os.path.join(AGENTS, "ana", "ana.py"), q, "--host", device, "--hours", str(hours),
               "--actor", "hcms-auto-triage", "--diagnose-only", "--no-save", "--json"])
    report = res.get("report") if isinstance(res.get("report"), str) else json.dumps(res, indent=1)
    return res, report


def investigate_isaac(device, backup, run=_run):
    res = run(["python3", os.path.join(AGENTS, "isaac", "backup.py"), device, "--backup", backup, "--json"])
    parts = [str(res.get("version_verdict") or ""), str(res.get("narrative") or "")]
    parts += [f"- {e}" for e in (res.get("evidence") or [])[:8]]
    parts += [f"- {e}" for e in (res.get("summary") or [])[:8]]
    return res, "\n".join(p for p in parts if p)


def queue_approval(route, device, key, question, report, approvals=APPROVALS):
    """(approval_id, duplicate). Mirrors supervisor/server.py queue_triage_approval's record."""
    os.makedirs(approvals, mode=0o700, exist_ok=True)
    path = f"hcms:{route}:{key}"
    with open(os.path.join(approvals, ".hcms-auto-triage.lock"), "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for f in glob.glob(os.path.join(approvals, "*.json")):
            try:
                with open(f) as fh:
                    rec = json.load(fh)
            except (OSError, ValueError):
                continue
            if rec.get("status") == "pending" and rec.get("path") == path:
                return rec.get("id"), True
        aid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        rec = {"id": aid, "action": "triage", "path": path, "content": None, "old_sha": None, "existed": False,
               "diff": str(report or "")[:20000], "question": question[:500], "conv": "hcmsauto",
               "created": time.time(), "status": "pending", "source": "hcms-auto-triage", "device": device}
        tmp = os.path.join(approvals, f".{aid}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(rec, fh)
        os.replace(tmp, os.path.join(approvals, f"{aid}.json"))
    return aid, False


def main(argv):
    if len(argv) != 4 or argv[0] not in ("auto-ana", "auto-isaac"):
        print(json.dumps({"error": "rejected: auto-ana DEVICE HOURS KEY | auto-isaac DEVICE BACKUP KEY"}))
        return 3
    verb, device, arg, key = argv
    if not DEV.match(device) or device in (".", "..") or not KEY.match(key):
        print(json.dumps({"error": "rejected: bad device or key"}))
        return 3
    route = "ana" if verb == "auto-ana" else "isaac"
    try:
        if route == "ana":
            if not arg.isdigit() or not 1 <= int(arg) <= 168:
                raise ValueError("hours must be 1..168")
            res, report = investigate_ana(device, int(arg))
            question = (f"HCMS auto-triage (/ana): failed job on {device} [{key}]. The proposed fix is in the report; "
                        "approve to accept it for implementation.")
        else:
            if not BACKUP.match(arg):
                raise ValueError("bad backup id")
            res, report = investigate_isaac(device, arg)
            question = (f"HCMS auto-triage (/isaac, read-only): flagged diff or drift on {device}, backup {arg} [{key}]. "
                        "Review the findings; nothing was approved.")
    except (ValueError, subprocess.TimeoutExpired, OSError) as exc:
        print(json.dumps({"route": route, "error": str(exc)[:200]}))
        return 1
    out = {"route": route, "device": device, "key": key, "verdict": res.get("verdict"),
           "at": dt.datetime.now().isoformat(timespec="seconds"), "approval_id": None, "duplicate": False}
    if res.get("error") and not (report or "").strip():
        out["error"] = str(res["error"])[:200]
    if key.startswith("dryrun-"):
        out["dry_run"] = True
        out["report_chars"] = len(report or "")
    else:
        out["approval_id"], out["duplicate"] = queue_approval(route, device, key, question, report)
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
