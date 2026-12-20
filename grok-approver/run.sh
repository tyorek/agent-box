#!/bin/bash
# grok-approver: after the hcms audits, Grok checks the approvable baselines and approves them (0022).
set -euo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
agent_lock
rc=0
python3 "$AGENT_DIR/approve.py" "reports/$(date -u +%Y-%m-%dT%H%MZ).md" || rc=$?
agent_publish state/approvals.json approvals.json || true   # also after a partial failure
exit "$rc"
