#!/usr/bin/env python3
"""isaac backup DEVICE [--backup ID]: was this HCMS backup, and the change in it, ours, and is it intact?

lab-automation-plan 0008 decision 11 (HCMS half), 0034. Read-only. Two read-only calls to CT 120 over a
restricted ssh key (a forced command on the HCMS side): `verify-backup` (content hash, archive readable,
files complete; names, sizes and hashes only) and `audit-events` (HCMS audit log rows, redacted). Then the
change is attributed from a change-window row, an HCMS audit event by a named actor, or an hcms agent run.
Integrity failure = Not ours (corruption or tampering is nobody's declared work). Integrity fine plus a
recorded reason = Ours. Anything else = Can't tell; regularity alone never clears it (0005). Without --approve it
never acknowledges or approves anything (the chat command and a plain run are read-only).

--approve --by USER is the HCMS /isaac button (lab-automation-plan 0035), reached only by the forced command bin/isaac-button:
it fetches the pending baseline and HCMS's triage of the diff, runs the scan, and then CODE approves the baseline through
supervisor/baselines.py, bound to the triage hash printed in the report, when and only when the backup is intact (hash
matches, archive readable, files complete, and the check itself ran on this exact backup). A security-relevant or unexplained
change does not stop the approval; it is written into the report and the approval log. A first-time baseline (no approved
baseline yet) is never approved here (0008 decision 4). No model is involved.
The report's first line is the version verdict (0037): GOOD / STILL GOOD / NOT GOOD for the scanned version, and if not good how far back
the newest good version is, from HCMS's read-only backup-history (supervisor/baselines.py history_of). It never changes what is approved.
Exit 0 Ours, 2 Not ours, 1 Can't tell.
"""
import argparse, csv, datetime as dt, json, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import isaac  # noqa: E402
from zoneinfo import ZoneInfo  # noqa: E402

ROOT = os.path.dirname(HERE)
for _d in ("lib", "supervisor"):
    sys.path.insert(0, os.path.join(ROOT, _d))

DEV = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RUN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def ssh(cfg, remote, run=subprocess.run):
    cmd = ["ssh", "-i", cfg["key"], "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes",
           "-o", f"UserKnownHostsFile={cfg['known_hosts']}", f"{cfg['user']}@{cfg['host']}", remote]
    p = run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout or "", p.stderr or ""


def verify(cfg, device, backup=None, run=subprocess.run):
    if not (cfg and cfg.get("host")):
        return {"unavailable": "HCMS ssh is not configured on the agent box (isaac/config.json hcms_ssh)"}
    try:
        rc, out, err = ssh(cfg, f"verify-backup {device}" + (f" --backup {backup}" if backup else ""), run)
        d = json.loads(out.strip().splitlines()[-1])
        if rc in (0, 2) and isinstance(d, dict):
            return d
        return {"unavailable": f"verify-backup exited {rc}: {(err or out)[-200:].strip()}"}
    except Exception as e:
        return {"unavailable": f"{type(e).__name__}: {str(e)[:160]}"}


def audit(cfg, device, since, run=subprocess.run):
    """HCMS audit rows for the device since an ISO time; None if the HCMS side doesn't offer them."""
    if not (cfg and cfg.get("host")):
        return None
    try:
        rc, out, _ = ssh(cfg, f"audit-events {device} --since {since}", run)
        rows = json.loads(out.strip().splitlines()[-1]) if rc == 0 else None
        if isinstance(rows, dict):          # `hcms audit-events` prints a report: {"device", "since", "events": [...]}
            rows = rows.get("events")
        return rows if isinstance(rows, list) else None
    except Exception:
        return None


def window_reason(path, device, t, tz):
    try:
        rows = list(csv.DictReader(open(path, newline=""), delimiter="\t"))
    except OSError:
        return None
    for r in rows:
        try:
            if not (isaac.parse_local(r["start"], tz) <= t <= isaac.parse_local(r["end"], tz)):
                continue
        except (KeyError, ValueError):
            continue
        if device.lower() in (r.get("hosts", "") + " " + r.get("what", "")).lower():
            return f"change window: {r['who']} {r['start']}-{r['end']} on {r['hosts']}: {r['what'][:90]} ({r.get('ref', '')})"
    return None


def audit_reasons(rows, t, hours=24):
    out = []
    for r in rows or []:
        try:
            et = dt.datetime.fromisoformat(str(r["created_at"]).replace("Z", "+00:00"))
            if et.tzinfo is None:
                et = et.replace(tzinfo=dt.timezone.utc)
        except (KeyError, ValueError):
            continue
        actor, action = str(r.get("actor", "")), str(r.get("action", ""))
        if actor in ("", "worker", "cli") or not action.startswith("baseline."):
            continue                      # scheduled work and plain backups explain nothing
        detail = r.get("detail") if isinstance(r.get("detail"), dict) else {}
        if str(detail.get("reason", "")).lower().startswith("isaac button"):
            continue                      # this button's own approvals must not explain the next change
        if t - dt.timedelta(hours=hours) <= et <= t + dt.timedelta(hours=1):
            out.append(f"HCMS audit log: {actor} {action} at {et.isoformat(timespec='minutes')}")
    return out[:3]


def judge(device, backup=None, now=None, run=subprocess.run):
    P = isaac.paths()
    cfg = isaac.load_json(P["cfg"], {})
    tz = ZoneInfo(isaac.load_json(P["engine_cfg"], {}).get("timezone", "America/Chicago"))
    v = verify(cfg.get("hcms_ssh"), device, backup, run)
    r = {"verdict": "Can't tell", "kind": "backup", "auto_ack": False, "device": device, "backup_id": v.get("backup_id", backup),
         "time": v.get("taken_at") or (now or dt.datetime.now(tz)).isoformat(timespec="minutes"), "evidence": [], "integrity": v}
    why = r["evidence"]
    if "unavailable" in v:
        why.append("integrity not checked: " + v["unavailable"])
    elif not v.get("ok"):
        bad = [k for k in ("hash_ok", "archive_readable") if v.get(k) is False] + (["missing files"] if v.get("missing") else []) \
              + (["unexpected files"] if v.get("unexpected") else [])
        why.append("integrity FAILED: " + (", ".join(bad) or "see notes") + " (a stored backup that fails its own checks is not declared work)")
        r["verdict"] = "Not ours"
        return r
    else:
        why.append(f"integrity OK: hash matches, archive readable, {v.get('files_found')} of {v.get('files_expected')} files present")
    try:
        t = dt.datetime.fromisoformat(r["time"].replace("Z", "+00:00"))
        t = t if t.tzinfo else t.replace(tzinfo=tz)
    except ValueError:
        t = now or dt.datetime.now(tz)
    reasons = [x for x in [window_reason(P["window"], device, t.astimezone(tz), tz)] if x]
    reasons += audit_reasons(audit(cfg.get("hcms_ssh"), device, (t - dt.timedelta(hours=24)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), run), t)
    slot = isaac.agent_slot({"agents": {n: a for n, a in isaac.load_json(P["agents"], {}).get("agents", {}).items() if n.startswith("hcms")}},
                            t.astimezone(tz), int(cfg.get("agent_window_min", 30)))
    if slot:
        reasons.append(f"agent run: {slot} cron slot began within {cfg.get('agent_window_min', 30)} min (agents.json)")
    r["reasons"] = reasons
    if reasons and "unavailable" not in v:
        r["verdict"] = "Ours"
    why += reasons or ["no change-window row, named HCMS audit event or hcms agent run explains this backup's change"]
    return r


# ------------------------------------------------------------ the HCMS /isaac button (0035)

WHO = re.compile(r"^[A-Za-z0-9._@-]{1,40}$")
SECURITY = ("security", "unclassified")
MAX_SEC, MAX_OTHER, MAX_LINES, MAX_LINE = 10, 10, 3, 200


def intact(v):
    """True only when the integrity check ran on a stored backup and every part of it passed."""
    return (isinstance(v, dict) and "unavailable" not in v and v.get("ok") is True and v.get("hash_ok") is True
            and v.get("archive_readable") is True and not v.get("missing") and not v.get("unexpected"))


def _logfile(name, env):
    return os.environ.get(env) or os.path.join(ROOT, *name)


def _append(path, text):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a") as f:
            f.write(text + "\n")
    except OSError:
        pass


def baselines_client():
    """The same Baselines class the supervisor chat uses (0027, 0028); the token file stays on this box."""
    import agentlib, baselines  # noqa: E402  (lib/ and supervisor/ are on sys.path above)
    cfg = agentlib.load_env(keys=("HCMS_URL",))
    token = os.environ.get("HCMS_OVERRIDE_TOKEN_FILE") or os.path.join(os.path.expanduser("~"), ".config", "hcms-override.token")
    log_path = _logfile(("logs", "isaac-button.log"), "ISAAC_BUTTON_TEXT_LOG")
    return baselines.Baselines(ROOT, token, cfg.get("HCMS_URL") or "http://192.168.99.12:8741",
                               lambda line: _append(log_path, dt.datetime.now().isoformat(timespec="seconds") + " " + line))


def triage_view(t):
    """What the report shows of HCMS's triage: verdict, hash, the security-relevant files with their changed lines."""
    import configaudit
    rows = sorted((f for f in t.get("files") or [] if f.get("category") != "volatile"),
                  key=lambda f: (configaudit.ORDER.get(f.get("category"), 1), f.get("path", "")))
    sec = [f for f in rows if f.get("category") in SECURITY]
    oth = [f for f in rows if f.get("category") not in SECURITY]

    def one(f, lines):
        d = {k: f[k] for k in ("path", "category", "change", "note") if f.get(k)}
        if lines and f.get("examples"):
            d["examples"] = {k: [str(x)[:MAX_LINE] for x in v[:MAX_LINES]] for k, v in f["examples"].items()}
        return d

    return {"verdict": t.get("verdict"), "reason": t.get("reason"), "hash": t.get("triage_hash") or "",
            "counts": t.get("counts") or {}, "baseline_version": t.get("baseline_version"), "version": t.get("version"),
            "security": [one(f, True) for f in sec[:MAX_SEC]], "security_total": len(sec),
            "other": [one(f, False) for f in oth[:MAX_OTHER]], "other_total": len(oth)}


def _summary(r, view):
    """The two sentences the report must carry (0035): what the security change was, and why it was made."""
    out = []
    if view is None:
        out.append("Security change: not known, HCMS's triage of this diff could not be read.")
    elif view["verdict"] != "agent_approvable" or view["security"]:
        what = "; ".join(f"{f['path']} ({f.get('category')}, {f.get('change')})" + (f": {f['note']}" if f.get("note") else "")
                         for f in view["security"]) or str(view.get("reason"))
        more = view["security_total"] - len(view["security"])
        out.append(f"Security change (HCMS triage: {view['verdict']}): {what}" + (f"; and {more} more" if more > 0 else "") + ".")
    else:
        out.append(f"Security change: none flagged by HCMS triage ({view.get('reason')}).")
    reasons = r.get("reasons") or []
    out.append("Why it was made: " + (" | ".join(reasons) if reasons else
               "no reason is recorded (no change-window row, baseline audit event or agent run explains it)."))
    return out


def version_verdict(r, view, history, version):
    """The first line of the report (0037): is THIS backup version good, or still good, and if not how far back the newest good one is.
    Good = intact now and no security-relevant (or unclassified) change against the approved baseline. Read-only, no model."""
    name, v = r["device"], r["integrity"]
    base_v = (history or {}).get("baseline_version") if isinstance(history, dict) else None
    if base_v is None and view:
        base_v = view.get("baseline_version")
    vers = (history or {}).get("versions") if isinstance(history, dict) else None
    first = vers[0] if vers else {}
    is_base = bool(first.get("baseline") or first.get("approved"))
    problems = []
    if not intact(v):
        problems.append("the integrity check could not run, so intact is unconfirmed" if "unavailable" in v else "it fails its integrity check")
    if view is None:
        problems.append("HCMS's triage of it could not be read")
    elif base_v is None:
        problems.append("there is no approved baseline to compare it with")
    elif view["security_total"]:
        problems.append(f"it has {view['security_total']} security-relevant change(s) against baseline v{base_v}")
    label = f"{name} v{version}" if version is not None else f"{name} backup {r.get('backup_id')}"
    if not problems:
        if is_base:
            return f"Version verdict: STILL GOOD. {label} is the approved baseline and is intact now."
        return f"Version verdict: GOOD. {label} is intact and has no security change vs baseline v{base_v}."
    out = f"Version verdict: NOT GOOD. {label}: " + "; ".join(problems) + "."
    if base_v is None and view is not None and intact(v):
        return out                          # nothing can be called good before the first baseline
    if not isinstance(history, dict) or not vers:
        return out + " Version history could not be read, so how far back the newest good version is is unknown."
    older = [x for x in vers if x.get("backup_id") != r.get("backup_id") and x.get("version") is not None
             and (version is None or x["version"] < version)]
    newest = next((x for x in older if x.get("good")), None)
    if newest is None:
        more = " (the walk was cut short; older ones were not checked)" if history.get("truncated") else ""
        return out + f" No good version found in the {len(older)} older version(s) checked{more}."
    back = (version - newest["version"]) if version is not None else None
    is_b = bool(newest.get("baseline"))
    between = [x for x in older if x["version"] > newest["version"]]
    return (out + f" Newest good version is {'the approved baseline ' if is_b else ''}v{newest['version']}"
            + (f", {back} version{'s' if back != 1 else ''} back" if back is not None else "")
            + f" (backup {newest['backup_id']}); go back to v{newest['version']}"
            + (f", none of the {len(between)} between is good." if between and not is_b else ".")
            + (" None between is good." if between and is_b else ""))


def _decide(r, pending, view, backup, who, bl):
    """(status, text). status is 'approved' only after HCMS accepted the approval."""
    v, name = r["integrity"], r["device"]
    if not pending:
        return "nothing_to_approve", (f"Scanned backup {r.get('backup_id') or backup}. HCMS lists no pending baseline for {name} "
                                      "(its newest backup already is the baseline), so there is nothing to approve.")
    if pending.get("first_baseline") is True or pending.get("baseline_version") is None or not pending.get("baseline_backup_id", True):
        return "needs_admin", (f"{name} has no approved baseline yet. A first-time baseline needs the admin in HCMS "
                               "(lab-automation-plan 0008 decision 4); this button never approves one.")
    cand = pending.get("candidate_backup_id")
    if backup != cand or r.get("backup_id") != cand:
        return "not_candidate", f"Backup {backup} is not the pending candidate ({cand}); only the pending candidate can be approved."
    if not intact(v):
        if "unavailable" in v:
            return "refused_integrity", "Not approved: the integrity check could not run, so intact is unconfirmed."
        return "refused_integrity", "Not approved: the stored backup failed its integrity check."
    if view is None:
        return "refused_triage", "Not approved: HCMS's triage could not be read, so there is no hash to bind the approval to."
    flagged = view["verdict"] != "agent_approvable"
    reasons = r.get("reasons") or []
    reason = (f"isaac button: {who} pressed /isaac in HCMS {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}; backup {backup} intact; "
              f"triage {view['verdict']} ({str(view.get('reason'))[:120]}) hash {view['hash'][:12]}; "
              + ("security-relevant change; " if flagged else "") + ("explained: " + reasons[0][:200] if reasons else "no reason recorded"))
    ok, why = bl.approve_scanned(backup, view["hash"], flagged, reason)
    if not ok:
        return "refused_hcms", "Not approved: " + why
    return "approved", (f"Approved {name} baseline v{view.get('version')} (triage hash {view['hash'][:12]}, "
                        f"{'override, ' if flagged else ''}by code through supervisor/baselines.py).")



NARRATIVE_SYSTEM = """You are Isaac, the admin's plain-English homelab cybersecurity governance analyst.
Frame the readout around governance: backup integrity and tampering, whether the change is explained by declared
maintenance or is unauthorized, and security-file drift. Why a backup job or service failed and how to fix it is /ana's job.
Given deterministic backup scan data (device, version, integrity check, changed files with sample diff lines, attribution reasons, and baseline approval outcome), write a concise 2 to 4 sentence conversational readout.
Rules:
- Say plainly what you noticed inside the backup and what it looks like (for example: "Noticed X changed in Y... looks like Z because ...").
- Do NOT open with a binary GOOD / NOT GOOD / YES / NO label, do NOT use markdown headers or bullet lists, and do NOT invent any file, line, or reason not present in the input.
- If a change-window row, audit event, or agent run explains the change, mention it naturally; if nothing explains it, say so plainly.
- Mention the integrity state if anything failed, and end with what happened to the baseline approval if an approval outcome is present."""


def _fallback_narrative(r, view):
    """Deterministic plain-English readout when the local LLM is unavailable or disabled."""
    dev = r.get("device") or "device"
    iv = r.get("integrity") or {}
    parts = []
    if "unavailable" in iv:
        parts.append(f"Could not verify the stored backup for {dev} ({iv['unavailable']}).")
    elif not intact(iv):
        parts.append(f"The stored backup for {dev} failed its integrity check ({', '.join(iv.get('notes') or ['corrupt or incomplete'])}).")
    else:
        parts.append(f"The stored backup for {dev} is intact.")
    if view is None:
        if r.get("button"):
            parts.append("HCMS triage details for the diff could not be read.")
    else:
        sec = view.get("security") or []
        oth = view.get("other") or []
        if sec:
            names = ", ".join(f["path"] for f in sec[:4])
            more = f" (+{view.get('security_total', len(sec)) - len(sec[:4])} more)" if view.get("security_total", len(sec)) > 4 else ""
            parts.append(f"Noticed security-relevant changes in {names}{more}.")
        elif oth:
            names = ", ".join(f["path"] for f in oth[:4])
            parts.append(f"Noticed routine config changes in {names} with no security-relevant edits flagged.")
        else:
            parts.append("No config changes were flagged against the baseline.")
    reasons = r.get("reasons") or []
    if reasons:
        parts.append("Matches " + "; ".join(reasons[:2]) + ".")
    elif view is not None and (view.get("security") or view.get("other")):
        parts.append("No change-window entry, audit event, or agent run explains the change yet.")
    ap = r.get("approval") or {}
    if ap.get("text"):
        parts.append(ap["text"].rstrip(".") + ".")
    return " ".join(parts)


def _call_qwen_narrative(payload, timeout=60):
    import urllib.request
    url = (os.environ.get("LOCAL_LLM_URL") or "http://192.168.99.9:8080").rstrip("/")
    model = os.environ.get("LOCAL_LLM_MODEL") or "qwen4-35b-a3b"
    body = json.dumps({
        "model": model,
        "max_tokens": 4096,
        "temperature": 0.2,
        "reasoning_effort": "low",
        "messages": [
            {"role": "system", "content": NARRATIVE_SYSTEM},
            {"role": "user", "content": json.dumps(payload, separators=(',', ':'))},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        url + "/v1/chat/completions", data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    choice = (data.get("choices") or [{}])[0]
    text = ((choice.get("message") or {}).get("content") or "").strip()
    if not text:
        raise RuntimeError("empty narrative")
    return " ".join(text.splitlines()).strip()


def narrate(r, view, history=None, llm_fn=None):
    """Plain-English 2-4 sentence backup readout via Qwen4; falls back cleanly if unreachable."""
    if llm_fn is None and os.environ.get("ISAAC_NO_LLM") == "1":
        return _fallback_narrative(r, view)
    iv = r.get("integrity") or {}
    payload = {
        "device": r.get("device"),
        "backup_id": r.get("backup_id"),
        "time": r.get("time"),
        "integrity": {k: iv[k] for k in ("ok", "hash_ok", "archive_readable", "files_expected", "files_found", "missing", "unexpected", "notes", "unavailable") if k in iv},
        "triage": view,
        "reasons": r.get("reasons") or [],
        "version_verdict": r.get("version_verdict"),
        "approval": r.get("approval"),
    }
    try:
        text = (llm_fn(NARRATIVE_SYSTEM, json.dumps(payload, separators=(',', ':'))) if llm_fn else _call_qwen_narrative(payload))
        return text.strip() if text and text.strip() else _fallback_narrative(r, view)
    except Exception:
        return _fallback_narrative(r, view)


def scan_and_approve(device, backup, who, bl=None, run=subprocess.run, now=None, llm_fn=None):
    """The button: scan, then approve when intact. Always returns a report; never raises."""
    bl = bl or baselines_client()
    pending, view, err = None, None, None
    try:
        pending = bl.pending_for(device)
    except Exception as e:
        err = f"cannot read pending baselines from HCMS: {type(e).__name__}: {str(e)[:120]}"
    if pending and not backup:
        backup = pending.get("candidate_backup_id")
    r = judge(device, backup, now, run)
    r["by"], r["button"] = who, True
    cand = pending.get("candidate_backup_id") if pending else None
    raw = None
    if backup:                            # the backup that was asked for, which need not be the pending candidate
        try:
            raw = bl.triage_of(backup)
            view = triage_view(raw)
        except Exception as e:
            if pending and backup == cand:
                err = f"cannot read HCMS triage: {type(e).__name__}: {str(e)[:120]}"
    r["triage"] = view
    history = None
    device_id = (raw or {}).get("device_id") or (pending or {}).get("device_id")
    if backup and device_id:              # the version verdict: read-only, and never changes what gets approved
        try:
            history = bl.history_of(device_id, backup)
        except Exception:
            history = None
    version = (raw or {}).get("version") if raw else None
    if version is None and isinstance(history, dict) and history.get("versions"):
        version = history["versions"][0].get("version")
    r["version_verdict"] = version_verdict(r, view, history, version)
    if err and not pending:
        status, text = "refused_hcms", "Not approved: " + err
    else:
        status, text = _decide(r, pending, view, backup, who, bl)
    r["approval"] = {"status": status, "approved": status == "approved", "text": text, "by": who,
                     "triage_hash": view["hash"] if view else "", "override": bool(view and view["verdict"] != "agent_approvable")}
    r["summary"] = [r["version_verdict"]] + _summary(r, view) + [text]
    r["narrative"] = narrate(r, view, history, llm_fn=llm_fn)
    if status == "approved":
        try:
            bl.publish_done({r["device"]: ("approved", "approved by the admin with the HCMS /isaac button")})
        except Exception:
            pass
    _append(_logfile(("state", "isaac-button-approvals.jsonl"), "ISAAC_BUTTON_LOG"), json.dumps({
        "at": dt.datetime.now().isoformat(timespec="seconds"), "device": r["device"], "backup_id": r.get("backup_id"), "by": who,
        "verdict": r["verdict"], "approval": r["approval"], "security": [f["path"] for f in (view or {}).get("security", [])],
        "reasons": r.get("reasons") or [], "report": r["summary"]}))
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(description="was this HCMS backup ours, and is it intact? (0008 decision 11; --approve is the 0035 button)")
    ap.add_argument("device"); ap.add_argument("--backup"); ap.add_argument("--json", action="store_true")
    ap.add_argument("--approve", action="store_true", help="the HCMS button: approve the baseline when the backup is intact")
    ap.add_argument("--by", help="who pressed the button (with --approve)")
    a = ap.parse_args(argv)
    if not DEV.match(a.device) or (a.backup and not RUN.match(a.backup)):
        print("bad device or backup id", file=sys.stderr)
        return 3
    if a.approve and not (a.by and WHO.match(a.by) and a.backup):
        print(json.dumps({"error": "--approve needs --backup ID and --by USER"}))
        return 3
    if a.approve:
        r = scan_and_approve(a.device, a.backup, a.by)
    else:
        r = judge(a.device, a.backup)
        r["narrative"] = narrate(r, None, None)
    if a.json:
        print(json.dumps(r))
    else:
        print(f"{r['verdict']}: backup of {r['device']} ({r['backup_id']}) at {r['time']}")
        for e in r["evidence"]:
            print("  - " + e)
        for e in r.get("summary", []):
            print("  * " + e)
    return {"Ours": 0, "Not ours": 2}.get(r["verdict"], 1)


if __name__ == "__main__":
    sys.exit(main())
