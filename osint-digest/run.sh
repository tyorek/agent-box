#!/bin/bash
# osint-digest -- nightly cross-outlet US policy digest + trending world stories, written by the
# local model (see CLAUDE.md and osint.py). Schedule in agents.json.
set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
agent_lock 1
agent_log "start"
python3 ./osint.py
rc=$?
REPORT="reports/$(date +%F).md"

# Claude audit gate: nothing the local model wrote is published until Claude has checked its labels
# against the sources. Exit 2 = held (the report is moved to reports/.held/).
if [ "$rc" -eq 0 ] && [ -s "$REPORT" ]; then
    python3 ../osint-audit/audit.py "$REPORT" "reports/.raw/$(date +%F).json" || rc=$?
fi

# Publish to the Homepage "News digest" tile (lands as /srv/digest/incoming/news.md on the Homepage CT).
# A failed push only warns -- the tile's stale marker shows it -- and never changes the exit status.
[ "$rc" -eq 0 ] && { agent_publish "$REPORT" news.md || true; }
exit "$rc"
