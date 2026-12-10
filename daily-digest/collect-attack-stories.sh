#!/bin/bash
# daily-digest/collect-attack-stories.sh -- prints the attack-stories section of the digest input.
# Named as attack-stories' digest collector in agents.json, so daily-digest calls it in place of
# the generic log-and-reports section.
set -uo pipefail
D="${AGENTS_DIR:-/home/agent/agents}/attack-stories"
echo "### attack-stories (every 5 minutes, facts posted at once; judges and writes a report at most hourly, only when a story is new or grew)"
echo "#### Run log (last 6 lines of logs/cron.log)"
echo '```'
tail -n 6 "$D/logs/cron.log" 2>&1
echo '```'
echo "#### Current stories (stories.jsonl, worst first: id severity events tactics entities)"
echo '```'
python3 - "$D/stories.jsonl" <<'PY' 2>&1
import json, sys
for l in list(open(sys.argv[1]))[:15]:
    s = json.loads(l)
    print(s["id"], s["severity"], s["events"], "/".join(s["tactics"]) or "-", " ".join(s["entities"][:4]),
          "(engine burn-in only)" if s.get("sources") == ["engine-learn"] else "",
          f"[ack: {s['ack']}]" if s.get("ack") else "")
PY
echo '```'
n=$(find "$D/reports" -maxdepth 1 -name '*.md' -mmin -1440 2>/dev/null | wc -l)
f=$(find "$D/reports" -maxdepth 1 -name '*.md' -mmin -1440 2>/dev/null | sort | tail -n 1)
if [ -n "$f" ]; then
    echo "#### Latest story report: $(basename "$f") (${n} written in the last 24 hours)"
    echo '````'
    head -c 8000 "$f"
    echo
    echo '````'
else
    echo "No story reports in the last 24 hours (nothing new or grown)."
fi
echo
