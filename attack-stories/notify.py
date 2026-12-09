#!/usr/bin/env python3
"""agent-box-platform 0018: stories are governance alerts, not outages. Post every new story of governance_notify_min
severity or higher (plus the verdict when one is flagged high or critical) to the cs-governance-alarms webhook
(DISCORD_WEBHOOK_CS_GOVERNANCE) so the Kuma monitor stays up. A status is posted once (it records "notified").
Exit 0 posted or already posted; 2 nothing to post; 1 the webhook is not set or the post failed, and run.sh then
falls back to the old Kuma down only when a high/critical story was flagged, so that never goes quiet."""
import json, os, sys
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import agentlib  # noqa: E402

RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}


def message(d):
    lines = []
    if d.get("alert"):
        ids = d.get("alert_ids") or d.get("ids") or []
        lines += [f"**attack-stories needs attention [{d.get('worst', '?')}]** {d.get('events_span', '')}",
                  f"{', '.join(ids)}: {d.get('verdict', '')}"]
    items = sorted(d.get("notify") or [], key=lambda x: -RANK.get(x.get("severity"), 0))
    if items:
        lines.append(f"**attack-stories: {len(items)} new** (low to critical)")
        for x in items[:12]:
            lines.append(f"`{x['id']}` **{x['severity']}** {x.get('span', '')}: {' -> '.join(x.get('tactics') or []) or 'no tactic'}"
                         f", {x.get('events', '?')} events, {', '.join(x.get('entities') or [])}")
        if len(items) > 12:
            lines.append(f"... and {len(items) - 12} more in the report")
    lines.append('Acknowledge: bin/ack set attack-stories <id> handled "note", or in the supervisor chat.')
    return "\n".join(lines)


def main():
    path = os.path.join(HERE, "last_status.json")
    try:
        with open(path) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return 2
    if not d.get("alert") and not d.get("notify"):
        return 2
    if d.get("time") and d.get("notified") == d.get("time"):
        return 0
    if not agentlib.discord_post("DISCORD_WEBHOOK_CS_GOVERNANCE", message(d), "attack-stories"):
        return 1
    d["notified"] = d.get("time")
    try:
        with open(path, "w") as f:
            json.dump(d, f)
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
