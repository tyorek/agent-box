#!/bin/bash
# deploy/lib.sh: leftovers are reported, runtime data isn't; old install backups are pruned.
. "$(dirname "$0")/lib.sh"
command -v rsync >/dev/null || { echo "ok rsync missing here, deploy checks skipped"; exit 0; }
. "$AGENTS_DIR/deploy/lib.sh"
S="$T/stage"; L="$T/live"; mkdir -p "$S" "$L"; cp -a "$AGENTS_DIR/." "$S/"; cp -a "$AGENTS_DIR/." "$L/"
mkdir -p "$L/wazuh-triage/state" "$L/attack-stories" "$L/state"
touch "$L/attack-stories/stories.py.pre-drill" "$L/daily-digest/run.sh.bak-20261124" "$L/wazuh-triage/state/seen.json" \
      "$L/attack-stories/stories.jsonl" "$L/state/acks.json" "$L/DEPLOYED" "$L/anomaly-engine/state.db"
unexpected_files "$S" "$L" > "$T/u.out"
expect "a .pre- copy is unexpected" "grep -qx 'attack-stories/stories.py.pre-drill' '$T/u.out'"
expect "a .bak copy is unexpected" "grep -qx 'daily-digest/run.sh.bak-20261124' '$T/u.out'"
expect "runtime data is not reported" "[ \$(wc -l < '$T/u.out') -eq 2 ]"
B="$T/bk"; mkdir -p "$B"
for i in 1 2 3 4 5; do touch -d "2026-11-0$i" "$B/agents-before-x$i.tgz" "$B/agents-before-x$i.tgz.crontab"; done
prune_backups "$B" 3 >/dev/null
expect "prune keeps the newest three backups" "[ \$(ls '$B'/*.tgz | wc -l) -eq 3 ] && [ -e '$B/agents-before-x5.tgz' ] && [ ! -e '$B/agents-before-x1.tgz' ]"
expect "prune removes the crontab beside a pruned backup" "[ ! -e '$B/agents-before-x1.tgz.crontab' ]"
a=$(supervisor_code "$S"); echo "# x" >> "$S/lib/agentlib.py"
expect "a lib change counts as new supervisor code" "[ '$a' != \"\$(supervisor_code '$S')\" ]"
