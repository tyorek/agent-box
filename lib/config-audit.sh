# lib/config-audit.sh -- the run of one hcms-*-audit agent; its run.sh sets GROUP and sources this.
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/agentlib.sh"
agent_init
agent_lock

COUNT=$(python3 "$AGENTS_DIR/lib/configaudit.py" collect "$GROUP" "$RUN_TMP/input.json" \
    "$RUN_TMP/external.json" "$RUN_TMP/facts.md" "$RUN_TMP/reported.json")
if [ "$COUNT" -eq 0 ]; then
    cp "$RUN_TMP/reported.json" state/reported.json
    agent_log "nothing new waiting for a baseline, skipping the model call"
    exit 0
fi

REPORT="reports/$(date -u +%Y-%m-%dT%H%MZ).md"
agent_log "$COUNT device(s) with a new difference -> ${REPORT}"
"$AGENTS_DIR/bin/llm-report" --input "$RUN_TMP/input.json" --report "$REPORT" \
    --task "Explain these HCMS baseline differences per AGENTS.md and write the report." \
    --ok-verdict "Nothing needs you" --no-escalate-on-flag \
    --backup-rotate --backup-input "$RUN_TMP/external.json"
{ echo; cat "$RUN_TMP/facts.md"; } >> "$REPORT"
# Remember what was reported only once the report exists, so a failed model call is retried.
cp "$RUN_TMP/reported.json" state/reported.json
