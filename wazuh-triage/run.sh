#!/bin/bash
# wazuh-triage/run.sh
# Pulls level>=7 Wazuh alerts from the last 12.5 hours, dedupes them
# deterministically, and only calls the model if a group is new or has grown
# since the last run (state tracked in state/seen.json).
#
# Expects WAZUH_INDEXER_URL / _USER / _PASS in agent.env (see
# wazuh-indexer-readonly-setup.md). Env, cwd, temp dir and the Kuma heartbeat
# come from lib/agentlib.sh; the schedule is in agents.json.

set -euo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
STATE_FILE="state/seen.json"
[ -f "$STATE_FILE" ] || echo '{}' > "$STATE_FILE"

QUERY='{
  "size": 2000,
  "sort": [{"@timestamp": "desc"}],
  "query": {
    "bool": {
      "filter": [
        {"range": {"@timestamp": {"gte": "now-12h-30m"}}},
        {"range": {"rule.level": {"gte": 7}}}
      ]
    }
  }
}'

RAW=$(curl -sS -k -u "${WAZUH_INDEXER_USER}:${WAZUH_INDEXER_PASS}" \
  -H 'Content-Type: application/json' \
  -X GET "${WAZUH_INDEXER_URL}/wazuh-alerts-*/_search" -d "$QUERY")

if ! echo "$RAW" | jq -e '.hits.hits' >/dev/null 2>&1; then
    echo "$RAW" > logs/last-indexer-error.json
    agent_log "unexpected response from indexer, see logs/last-indexer-error.json" >&2
    exit 1
fi

# Dedupe by rule id + agent name: count, latest timestamp, keep one description.
echo "$RAW" | jq '
  [.hits.hits[]._source | {
    timestamp: ."@timestamp",
    rule_id: .rule.id,
    level: .rule.level,
    description: .rule.description,
    agent: .agent.name,
    agent_ip: (.agent.ip // "n/a")
  }]
  | group_by([.rule_id, .agent])
  | map({
      rule_id: .[0].rule_id,
      level: .[0].level,
      description: .[0].description,
      agent: .[0].agent,
      agent_ip: .[0].agent_ip,
      count: length,
      latest: (map(.timestamp) | max)
    })
  | sort_by(-.level)
' > "$RUN_TMP/alerts_all.json"

# Keep only groups that are new, or whose latest occurrence is newer than
# what was reported last time -- i.e. real change since the last run.
jq -n --argjson all "$(cat "$RUN_TMP/alerts_all.json")" --argjson state "$(cat "$STATE_FILE")" '
  $all | map(select(
    ((.rule_id|tostring) + "|" + .agent) as $key
    | (($state[$key].latest) // "") as $prev
    | .latest > $prev
  ))
' > "$RUN_TMP/alerts.json"

COUNT=$(jq 'length' "$RUN_TMP/alerts.json")
if [ "$COUNT" -eq 0 ]; then
    agent_log "no new/changed alert groups since last run, skipping the model call"
    exit 0
fi

TS=$(date -u +%Y-%m-%dT%H%MZ)
REPORT="reports/${TS}.md"

agent_log "$COUNT distinct alert group(s), running triage -> ${REPORT}"
"$AGENTS_DIR/bin/llm-report" \
  --input "$RUN_TMP/alerts.json" \
  --report "$REPORT" \
  --task "Triage these deduplicated Wazuh alerts (level 7 and up, new or changed since the last run) per CLAUDE.md and write the report." \
  --ok-verdict "Nothing actionable"

# Only mark these groups as seen after a successful report, so a failed
# model call doesn't silently suppress them on the next run.
jq -n --argjson state "$(cat "$STATE_FILE")" --argjson all "$(cat "$RUN_TMP/alerts_all.json")" '
  $state + ( $all | map({ key: ((.rule_id|tostring) + "|" + .agent), value: {latest: .latest, count: .count} }) | from_entries )
' > "${STATE_FILE}.tmp" && mv "${STATE_FILE}.tmp" "$STATE_FILE"

# TODO: once a notification channel is decided (push/email/Slack/etc), add a
# check here that greps the report for a "flag" and only then notifies --
# per the rollout plan, report-only for the first 1-2 weeks while tuning.
