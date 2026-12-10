#!/bin/bash
# attack-stories/run.sh (P11-P13) -- every 5 minutes (agents.json; judging at most hourly). Builds attacker stories
# (stories.py), publishes the dashboard data, and reports to the Kuma monitor KUMA_PUSH_ATTACK_STORIES:
# up when the run completed. A flagged high or critical story is posted to the cs-governance-alarms webhook
# (notify.py, agent-box-platform 0018) and does not mark Kuma down; only if that post is impossible does it fall
# back to down with the verdict. Output goes to logs/cron.log through the crontab.
set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
# 0019: runs every 5 minutes and overlap on purpose: stories.py posts the facts at once (facts.lock) and judges at most
# hourly under its own judge.lock, so a long judging run never delays a detection run. No run-wide lock here.
touch "$RUN_TMP/start"
/usr/bin/python3 stories.py
rc=$?

# P13: publish the dashboard data to the Homepage viewer.
[ -f attack.json ] && { agent_publish attack.json attack.json || true; }

KUMA_MSG="ok"
if [ "$rc" -ne 0 ]; then
    KUMA_MSG="stories.py exit $rc"
elif [ -f last_status.json ] && [ last_status.json -nt "$RUN_TMP/start" ]; then   # only a run that judged wrote it
    alert_msg=$(python3 - <<'PY'
import json
d = json.load(open("last_status.json"))
if d.get("alert"):
    sp, ids = d.get("events_span", ""), ",".join(d.get("ids", []))
    print("[" + d["worst"] + "] " + (sp + " " if sp else "") + (ids + ": " if ids else "") + d["verdict"])
PY
)
    /usr/bin/python3 notify.py; nrc=$?    # 0018: every new story goes to cs-governance-alarms; rc 0 posted, 2 nothing, 1 failed
    if [ -z "$alert_msg" ]; then KUMA_MSG="ok"; [ "$nrc" = 0 ] && KUMA_MSG="ok (stories posted to cs-governance-alarms)"
    elif [ "$nrc" = 0 ]; then KUMA_MSG="ok (alert posted to cs-governance-alarms)"   # not an outage
    else KUMA_STATUS=down; KUMA_MSG="$alert_msg"; fi   # no webhook or post failed: fall back to the Kuma page
fi
agent_trim_log logs/cron.log
exit "$rc"
