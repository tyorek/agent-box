#!/bin/bash
# attack-stories/run.sh (P11-P13) -- hourly at :17 (agents.json). Builds attacker stories
# (stories.py), publishes the dashboard data, and reports to the Kuma monitor KUMA_PUSH_ATTACK_STORIES:
# up when the run completed. A flagged high or critical story is posted to the cs-governance-alerts webhook
# (notify.py, agent-box-platform 0018) and does not mark Kuma down; only if that post is impossible does it fall
# back to down with the verdict. Output goes to logs/cron.log through the crontab.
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
    if [ -z "$alert_msg" ]; then KUMA_MSG="ok"
    elif /usr/bin/python3 notify.py; then KUMA_MSG="ok (alert posted to cs-governance-alerts)"   # 0018: not an outage
    else KUMA_STATUS=down; KUMA_MSG="$alert_msg"; fi   # no webhook or post failed: fall back to the Kuma page
fi
agent_trim_log logs/cron.log
exit "$rc"
