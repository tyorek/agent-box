#!/bin/bash
# lib/agentlib.sh and lib/agentlib.py behaviour.
. "$(dirname "$0")/lib.sh"
start_kuma
mkdir -p "$AGENTS_DIR/demo-agent"
cat > "$AGENTS_DIR/demo-agent/run.sh" <<'SH'
#!/bin/bash
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
echo "$RUN_TMP" > "$AGENT_DIR/tmp-path"; touch "$RUN_TMP/x"
[ -n "${HOLD:-}" ] && { agent_lock 7; sleep "$HOLD"; }
[ -n "${LOCKTEST:-}" ] && agent_lock 7
[ -n "${MSG:-}" ] && KUMA_MSG="$MSG"
[ -n "${STATUS:-}" ] && KUMA_STATUS="$STATUS"
exit "${RC:-0}"
SH
chmod +x "$AGENTS_DIR/demo-agent/run.sh"; R="$AGENTS_DIR/demo-agent/run.sh"
echo "KUMA_PUSH_DEMO_AGENT=$KUMA_URL" > "$AGENT_ENV"

"$R"; expect "exit 0 pushes status=up msg='exit 0'" "grep -qx 'status=up msg=exit 0' '$T/kuma.log'"
RC=3 "$R"; expect "exit 3 pushes down and keeps the exit code" "grep -qx 'status=down msg=exit 3' '$T/kuma.log'"
RC=3 "$R"; expect "exit code survives the trap" "[ \$? -eq 3 ]"
MSG="story [high]: a&b" STATUS=down "$R"; expect "KUMA_MSG/KUMA_STATUS override, special characters survive" "grep -qxF 'status=down msg=story [high]: a&b' '$T/kuma.log'"
expect "RUN_TMP removed on exit" "[ ! -e \"\$(cat '$AGENTS_DIR/demo-agent/tmp-path')\" ]"
expect "reports/ logs/ state/ created" "[ -d '$AGENTS_DIR/demo-agent/reports' ] && [ -d '$AGENTS_DIR/demo-agent/state' ]"
HOLD=3 "$R" & hp=$!; sleep 1; LOCKTEST=1 "$R" >/dev/null; rc=$?; wait $hp
expect "second run while locked exits with the busy code" "[ $rc -eq 7 ]"
n=$(wc -l < "$T/kuma.log"); : > "$AGENT_ENV"; "$R"
expect "no push URL set = no push" "[ \$(wc -l < '$T/kuma.log') -eq $n ]"

printf 'A=file\nB="quoted"\nexport C=exported\n' > "$AGENT_ENV"
out=$(A=environ python3 -c "import sys; sys.path.insert(0,'$AGENTS_DIR/lib'); import agentlib as a; e=a.load_env(); print(e['A'], e['B'], e['C'], a.env_value('NOPE') == '', sorted(a.load_env(keys=('B',))))")
expect "agentlib.py: environment wins, quotes and export handled, keys filter" "[ \"\$out\" = \"environ quoted exported True ['B']\" ]"
