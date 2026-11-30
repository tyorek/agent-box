#!/bin/bash
# attack-stories/run.sh (P11-P13) -- hourly at :17 (agents.json). Builds attacker stories
# (stories.py), publishes the dashboard data, and reports to the Kuma monitor KUMA_PUSH_ATTACK_STORIES:
# down with the verdict when a high or critical story was flagged, so Kuma's Discord notification
# fires; up otherwise. Output goes to logs/cron.log through the crontab.
set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
agent_lock 0
rm -f last_status.json
/usr/bin/python3 stories.py
rc=$?

# P13: publish the dashboard data to the Homepage viewer.
[ -f attack.json ] && { agent_publish attack.json attack.json || true; }

KUMA_MSG="ok"
if [ "$rc" -ne 0 ]; then
    KUMA_MSG="stories.py exit $rc"
elif [ -f last_status.json ]; then
    alert_msg=$(python3 - <<'PY'
import json
d = json.load(open("last_status.json"))
if d.get("alert"):
    sp, ids = d.get("events_span", ""), ",".join(d.get("ids", []))
    print("[" + d["worst"] + "] " + (sp + " " if sp else "") + (ids + ": " if ids else "") + d["verdict"])
PY
)
    if [ -n "$alert_msg" ]; then KUMA_STATUS=down; KUMA_MSG="$alert_msg"; else KUMA_MSG="ok"; fi
fi
agent_trim_log logs/cron.log
exit "$rc"
