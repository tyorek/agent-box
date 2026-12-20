#!/bin/bash
# publish.sh: push the approvals board to the Homepage viewer. Used by run.sh and by the supervisor
# after an approval. No agent_init: this is not an agent run, so it must not push Kuma.
set -euo pipefail
AGENT_NAME=grok-approver            # agent_log needs it, and agent_init is not run here
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
# shellcheck disable=SC1090
[ -r "$AGENT_ENV" ] && . "$AGENT_ENV"
cd "$(dirname "$(readlink -f "$0")")"
mkdir -p logs
agent_publish state/approvals.json approvals.json
