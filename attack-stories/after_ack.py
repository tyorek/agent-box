#!/usr/bin/env python3
"""Run by agentlib after an ack (agents.json on_ack): once every story behind the last page is acknowledged,
in any state, push the Kuma monitor up instead of leaving it down until the next hourly run."""
import json, os, sys
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import agentlib  # noqa: E402


def main():
    path = os.path.join(HERE, "last_status.json")
    try:
        with open(path) as f:
            last = json.load(f)
    except (OSError, ValueError):
        return 0     # a run is in progress (it re-reads acks before paging) or nothing is flagged
    ids = last.get("alert_ids") or last.get("ids") or []
    if not last.get("alert") or not ids or not all(agentlib.ack_for("attack-stories", i) for i in ids):
        return 0
    if not agentlib.kuma_push("KUMA_PUSH_ATTACK_STORIES", "up", "acknowledged: " + ",".join(ids)):
        return 1
    last["alert"] = False
    with open(path + ".tmp", "w") as f:
        json.dump(last, f)
    os.replace(path + ".tmp", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
