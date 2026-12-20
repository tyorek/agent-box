# wazuh-triage

@../lib/prompts/common.md

## Job
The input is a JSON list of level 7+ Wazuh alert groups (one per rule and host: `id` = "<rule>|<host>", count, latest time) that are new or grew since the last run. Decide whether anything needs a human now.

## Report
1. First line: `Nothing actionable`, or a short flag naming what needs attention.
2. A short grouped list of what fired (rule, host, count, level), with each group's `id`; not a row dump.
3. For each flag, one or two sentences on why: privilege escalation, auth failures clustering on one host, a rule on a host that doesn't normally fire it. Known-noisy rules and single blips are routine.
4. Groups with an `ack`: one line each with the status; they don't make the verdict a flag unless `ack_note` says activity came after a `handled` ack.
