#!/bin/bash
# supervisor/server.py kuma_push(): pushes through agentlib with the approvals state as the message.
. "$(dirname "$0")/lib.sh"
start_kuma
echo "KUMA_PUSH_SUPERVISOR_APPROVALS=$KUMA_URL" > "$AGENT_ENV"
mkdir -p "$T/home/agents/supervisor/approvals" "$T/home/agents/supervisor/logs"; cp "$AGENTS_DIR/agents.json" "$T/home/agents/"
cd "$AGENTS_DIR/supervisor" && SUPERVISOR_HOME="$T/home" SUPERVISOR_DIR="$T/home/agents/supervisor" \
  KUMA_PUSH_SUPERVISOR_APPROVALS="$KUMA_URL" timeout 30 python3 -c "
import sys; sys.argv=['server.py']
src=open('server.py').read(); cut=src.index('def kuma_loop')
g={'__file__':'server.py','__name__':'chk'}; exec(compile(src[:cut],'server.py','exec'),g)
g['kuma_push']()" >/dev/null 2>&1
expect "no approvals pending pushes up through agentlib" "grep -qx 'status=up msg=No approvals waiting' '$T/kuma.log'"
