#!/usr/bin/env python3
"""approvalboard -- what the Homepage approvals tile shows: device, decision, reason (lab-automation-plan 0027).

Written by grok-approver and by the supervisor's approval command. The viewer is published through NPM,
so nothing else goes in: no changed lines, no paths, no hashes, no error text.
"""
import datetime as dt
import fcntl
import json
import os

KEEP_APPROVED_DAYS = 7
FULL = "state/board.json"          # under grok-approver/
PUBLISHED = "state/approvals.json"


def update(folder, entries, pending=None):
    """entries: {device: (decision, reason)}. pending: names HCMS still lists; a held device that
    left the list was decided elsewhere and is dropped."""
    os.makedirs(os.path.join(folder, "state"), exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    with open(os.path.join(folder, "state", ".board.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(os.path.join(folder, FULL)) as f:
                board = json.load(f)
        except (OSError, ValueError):
            board = {}
        for name, (decision, reason) in entries.items():
            old = board.get(name) or {}
            if (old.get("decision"), old.get("reason")) != (decision, reason):
                board[name] = {"decision": decision, "reason": " ".join(str(reason).split())[:300],
                               "at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
        cutoff = (now - dt.timedelta(days=KEEP_APPROVED_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for name, row in list(board.items()):
            if row["decision"] == "approved":
                if row["at"] < cutoff:
                    del board[name]
            elif pending is not None and name not in pending:
                del board[name]
        rows = [{"device": n, **r} for n, r in sorted(board.items(), key=lambda i: (i[1]["decision"] == "approved", i[0]))]
        for path, obj in ((FULL, board), (PUBLISHED, {"updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "rows": rows})):
            with open(os.path.join(folder, path) + ".tmp", "w") as f:
                json.dump(obj, f)
            os.replace(os.path.join(folder, path) + ".tmp", os.path.join(folder, path))


def known(folder):
    try:
        with open(os.path.join(folder, FULL)) as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()
