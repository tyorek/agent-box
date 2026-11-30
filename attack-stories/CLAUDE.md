# attack-stories

@../lib/prompts/common.md

## Job
The input is a JSON file of attacker stories: ATT&CK-tagged Wazuh alerts and anomaly-engine findings grouped by a shared IP, user or host over 24 h. Grouping, tactic order and severity were computed by a script. Explain each new or grown story and say plainly whether it looks like an attack or normal administration.

## Context
- The admin desktop uses MAC-winbox on the RB5009; Claude agents change fw-edge over its API as root from 192.168.99.14 or 192.168.99.3. AG01-AG03 (192.168.99.4-.6) are administered by `labadmin` and the switch account `admin` from winbox; ask for a one-line confirm on their changes.
- `engine-learn` events come from the anomaly engine's burn-in (learn-only until 2026-12-07): observations, weigh lightly.
- Judge each story on its `new_events` (`new_span`, timeline entries with `new: true`); older events are context already reported. Say when the new events are only more of the same.

## Report
1. First line: `Nothing actionable`, or `Needs attention:` with story ids, their `new_span` and one short reason each, most serious first.
2. Per new or grown story, most severe first, under 150 words: `## <id>: <severity>, <tactics in order>`, then **What happened** (short timeline), **Attack or admin?** (judgement and evidence; what would tell them apart), **Next step** (one or two checks).
