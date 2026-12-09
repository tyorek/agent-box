#!/usr/bin/env python3
"""agent-box-platform 0018: a flagged high or critical story is a governance alert, not an outage. Post it to the
cs-governance-alerts webhook (DISCORD_WEBHOOK_CS_GOVERNANCE) so the Kuma monitor stays up. Exit 0 when it was posted;
1 when the webhook is not set or the post failed, and run.sh then falls back to the old Kuma down so nothing goes quiet."""
import json, os, sys
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import agentlib  # noqa: E402


def message(d):
    ids = d.get("alert_ids") or d.get("ids") or []
    span = d.get("events_span", "")
    return (f"**attack-stories [{d.get('worst', '?')}]** {span}\n{', '.join(ids)}: {d.get('verdict', '')}\n"
            f"Acknowledge: bin/ack set attack-stories <id> handled \"note\", or in the supervisor chat.")


def main():
    try:
        with open(os.path.join(HERE, "last_status.json")) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return 1
    if not d.get("alert"):
        return 1
    return 0 if agentlib.discord_post("DISCORD_WEBHOOK_CS_GOVERNANCE", message(d), "attack-stories") else 1


if __name__ == "__main__":
    sys.exit(main())
