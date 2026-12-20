#!/bin/bash
# make-override-token.sh -- run on pve. Creates the HCMS agent token the supervisor uses to approve the
# baselines the admin names (lab-automation-plan 0027) on CT 120 and pipes it straight into CT 107, mode 600.
# The value is never printed, put in a variable or written anywhere else. Dry run unless --apply.
set -euo pipefail
HCMS_CT=120 AGENT_CT=107 NAME=supervisor-override
SCOPES=baseline:triage,baseline:approve,baseline:override
DEST=/home/agent/.config/hcms-override.token
HCMS=/opt/hcms/current/.venv/bin/hcms
if [ "${1:-}" != --apply ]; then
    echo "would create token '$NAME' ($SCOPES) on CT $HCMS_CT and store it in CT $AGENT_CT:$DEST"
    pct exec "$HCMS_CT" -- runuser -u hcms -- "$HCMS" agent-token list
    exit 0
fi
pct exec "$AGENT_CT" -- test ! -e "$DEST" || { echo "$DEST already exists; revoke and remove it first" >&2; exit 1; }
pct exec "$HCMS_CT" -- runuser -u hcms -- "$HCMS" agent-token create "$NAME" --scopes "$SCOPES" |
    pct exec "$AGENT_CT" -- su agent -s /bin/sh -c "umask 077; cat > '$DEST'"
pct exec "$AGENT_CT" -- sh -c "grep -q '^hcmsa_' '$DEST' && stat -c '%U %a %n' '$DEST'" ||
    { echo "no token arrived; revoke '$NAME' on CT $HCMS_CT and check the output above" >&2; exit 1; }
