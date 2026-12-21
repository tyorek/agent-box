#!/usr/bin/env python3
"""grok-approver -- Grok audits pending HCMS baselines and approves the safe ones (lab-automation-plan 0022).

HCMS decides what may be approved at all (verdict agent_approvable; this token has no override).
On top of that: a backup identical to its baseline is approved as is; anything with changes is approved
only if Grok says so in the exact JSON asked for. Any doubt or failure leaves it pending; everything left pending is posted to Discord once.

    approve.py REPORT      writes REPORT only when there is something new to say
"""
import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import agentlib  # noqa: E402
import approvalboard  # noqa: E402
import configaudit  # noqa: E402
import llmreport  # noqa: E402

STATE = "state/held.json"
NOTIFIED = "state/notified.json"
WEBHOOK = "DISCORD_WEBHOOK_CS_GOVERNANCE"


def post(base, token, path, body):
    req = urllib.request.Request(base.rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def decision(text):
    """(approve, reason), or None if the answer is not the JSON asked for. Only a literal true approves.
    Accepts either a bare JSON object or a Grok CLI response ending with that JSON object."""
    cleaned = llmreport.clean(text.replace("```json", "```")).strip()
    d = None
    try:
        d = json.loads(cleaned)
    except ValueError:
        dec = json.JSONDecoder()
        for idx in range(len(cleaned) - 1, -1, -1):
            if cleaned[idx] != "{":
                continue
            try:
                obj, end = dec.raw_decode(cleaned, idx)
            except ValueError:
                continue
            tail = cleaned[end:].strip()
            if isinstance(obj, dict) and (not tail or tail == "```"):
                d = obj
                break
    try:
        if not isinstance(d, dict) or not isinstance(d["approve"], bool):
            return None
        reason = " ".join(str(d["reason"]).split())[:300]
        return d["approve"] is True and bool(reason), reason or "no reason given"
    except (KeyError, TypeError):
        return None


def audit(cfg, system, item):
    """(approve, reason, who). Grok only; there is no second outside model.
    approve None: Grok gave no usable answer, so the item stays pending and is tried again next run."""
    user = "<input>\n" + json.dumps(item, indent=1) + "\n</input>"
    try:
        answer = decision(llmreport.call_grok(cfg, system, user))
    except RuntimeError as e:
        return None, str(e), ""
    if answer is None:
        return None, "Grok's answer was not the JSON asked for", ""
    return answer[0], answer[1], "Grok"


def notify(waiting):
    """Post once per difference left for the admin, whatever held it. A failed post is tried again next run."""
    try:
        with open(NOTIFIED) as f:
            told = json.load(f)
    except (OSError, ValueError):
        told = {}
    new = {n: h for n, h in waiting.items() if told.get(n) != h}
    if new:
        msg = (f"HCMS baselines waiting for your approval ({len(new)}): " + ", ".join(sorted(new))
               + ". Reasons are in grok-approver/reports on the agent box.")
        if agentlib.discord_post(WEBHOOK, msg, "grok-approver"):
            told.update(new)
        else:
            print(f"could not notify: {WEBHOOK} is not set or the post failed", file=sys.stderr)
    with open(NOTIFIED, "w") as f:
        json.dump({n: h for n, h in told.items() if waiting.get(n) == h}, f)


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip()); return 2
    env = agentlib.load_env(keys=("HCMS_GROK_TOKEN", "HCMS_URL"))
    token, base = env.get("HCMS_GROK_TOKEN"), env.get("HCMS_URL") or "http://192.168.99.12:8741"
    if not token:
        print("HCMS_GROK_TOKEN is not set in agent.env", file=sys.stderr); return 1
    cfg = llmreport.load_settings()
    system = agentlib.load_prompt(os.path.join(HERE, "AGENTS.md"))
    try:
        with open(STATE) as f:
            held = json.load(f)
    except (OSError, ValueError):
        held = {}
    try:
        pending = configaudit.get(base, token, "/api/baselines/pending")
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"cannot read HCMS: {e}", file=sys.stderr); return 1
    lines, now_held, failed, unaudited = [], {}, 0, {}
    board, listed = {}, approvalboard.known(HERE)   # for the Homepage tile: fixed wording or the auditor's reason
    for dev in pending:
        name, bid = dev["device_name"], dev["candidate_backup_id"]
        try:
            report = configaudit.get(base, token, f"/api/backups/{bid}/triage")
        except (urllib.error.URLError, OSError, ValueError) as e:
            unaudited[name] = bid
            board[name] = ("held", "could not be checked: HCMS triage failed")
            lines.append(f"- {name}: not checked, HCMS triage failed ({e})"); failed += 1; continue
        h = report.get("triage_hash") or ""
        if held.get(name) == h:
            now_held[name] = h
            if report.get("verdict") != "agent_approvable":
                board[name] = ("needs you", report.get("reason") or "needs an admin")
            elif name not in listed:
                board[name] = ("held", "held on an earlier run")
            continue
        files, more = configaudit.files_of(report, True, include_volatile=True, max_files=40)
        if report.get("verdict") != "agent_approvable":
            now_held[name] = h
            board[name] = ("needs you", report.get("reason") or "needs an admin")
            lines.append(f"- {name}: left for the admin, {report.get('reason')}"); continue
        counts = report.get("counts") or {}
        counted_changes = sum(int(v or 0) for v in counts.values())
        if not report.get("files") and not counted_changes:
            ok, why, by = True, "identical to the approved baseline", "no model needed"
        elif more:
            now_held[name] = h
            board[name] = ("held", "too many changed files to audit")
            lines.append(f"- {name}: left for the admin, too many changed files to audit"); continue
        else:
            item = {"device": name, "type": dev.get("device_type"),
                    "backup_version": dev.get("candidate_version"),
                    "baseline_version": dev.get("baseline_version"),
                    "hcms_reason": report.get("reason"),
                    "counts": counts, "files": files}
            ok, why, by = audit(cfg, system, item)
        if ok is None:
            unaudited[name] = h
            board[name] = ("held", "not audited: Grok gave no usable answer")
            lines.append(f"- {name}: held pending your approval, not audited ({why})"); failed += 1; continue
        if not ok:
            now_held[name] = h
            board[name] = ("held", f"{by}: {why}")
            lines.append(f"- {name}: {by} held it: {why}"); continue
        try:
            post(base, token, f"/api/backups/{bid}/baseline/triage-approve",
                 {"reason": f"{by}: {why}"[:500], "expected_triage_hash": h, "override": False})
            board[name] = ("approved", f"{by}: {why}")
            lines.append(f"- {name}: approved v{dev.get('candidate_version')} ({by}: {why})")
        except urllib.error.HTTPError as e:
            unaudited[name] = h
            board[name] = ("held", "HCMS refused the approval")
            lines.append(f"- {name}: HCMS refused the approval (HTTP {e.code})"); failed += 1
        except (urllib.error.URLError, OSError, ValueError) as e:
            unaudited[name] = h
            board[name] = ("held", "the approval call failed")
            lines.append(f"- {name}: approval failed ({e})"); failed += 1
    os.makedirs("state", exist_ok=True)
    with open(STATE, "w") as f:
        json.dump(now_held, f)
    approvalboard.update(HERE, board, pending={d["device_name"] for d in pending})
    notify({**now_held, **unaudited})
    if lines:
        os.makedirs(os.path.dirname(argv[1]) or ".", exist_ok=True)
        with open(argv[1], "w") as f:
            f.write("# Baseline approvals\n\n" + "\n".join(lines) + "\n")
        print("\n".join(lines))
    else:
        print("nothing new to approve")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
