#!/bin/bash
# anomaly-engine/run.sh -- every 5 minutes (3-58/5, two minutes after the collector's flow export;
# schedule in agents.json). See README.md. Output goes to logs/cron.log through the crontab.
set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
agent_lock 0
/usr/bin/python3 engine.py
rc=$?
[ "$rc" -eq 0 ] && KUMA_MSG="ok" || KUMA_MSG="engine.py exit $rc"
agent_trim_log logs/cron.log
exit "$rc"
