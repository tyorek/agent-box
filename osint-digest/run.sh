#!/bin/bash
# osint-digest -- nightly cross-outlet US policy digest + trending world stories, written by the
# local model (see CLAUDE.md and osint.py). Schedule in agents.json (04:30, retries 10:30 and 16:30).
# Each run: 1) re-audit held reports of the last 3 days (a Claude usage limit or login problem clears
# on its own); 2) write today's digest only if there is none yet, published or held; 3) publish the
# newest audited report. The supervisor chat can start it too (agents.json supervisor.runnable).
set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
agent_lock 1
agent_log "start"
AUDIT=../osint-audit/audit.py
rc=0; changed=""

# 1. Retry held audits. Exit 2 = held again (the report goes back to reports/.held/).
cutoff=$(date -d "-3 days" +%F)
for held in reports/.held/????-??-??.md; do
    [ -e "$held" ] || continue
    d=$(basename "$held" .md); raw="reports/.raw/$d.json"
    [[ "$d" > "$cutoff" ]] && [ -s "$raw" ] || continue
    agent_log "re-auditing held report $d"
    mv "$held" "reports/$d.md"
    if python3 "$AUDIT" "reports/$d.md" "$raw"; then changed=1; else r=$?; rc=$r; fi
done

# 2. Today's digest, unless one already exists (published, recovered above, or still held).
REPORT="reports/$TODAY.md"
if [ -s "$REPORT" ] || [ -e "reports/.held/$TODAY.md" ]; then
    agent_log "today's digest already exists; not running the local model"
else
    python3 ./osint.py; r=$?
    if [ "$r" -ne 0 ]; then
        rc=$r
        [ "$r" -eq 3 ] && KUMA_MSG="local model not on the GPU (CPU fallback); stopped early, retried on the next run"
    elif [ -s "$REPORT" ]; then
        # Claude audit gate: nothing the local model wrote is published until Claude has checked it.
        if python3 "$AUDIT" "$REPORT" "reports/.raw/$TODAY.json"; then changed=1; else r=$?; rc=$r; fi
    fi
fi

# 3. Publish the newest audited report to the Homepage "News digest" tile. A failed push only warns.
latest=$(ls reports/????-??-??.md 2>/dev/null | sort | tail -1)
[ -n "$changed" ] && [ -n "$latest" ] && { agent_publish "$latest" news.md || true; }

if [ "$rc" -eq 2 ] && [ -z "${KUMA_MSG:-}" ]; then
    kind=$(tail -1 "$(dirname "$AUDIT")/audit-log.jsonl" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("kind","content"))' 2>/dev/null)
    KUMA_MSG="held for audit (${kind:-unknown}); retried on the next run"
fi
exit "$rc"
