#!/bin/bash
# daily-digest/collect-isaac-button.sh -- the HCMS /isaac button's presses in the last 24 h (lab-automation-plan 0035).
# Every approval is already in HCMS's audit log; this puts the ones that need a second look in front of the admin:
# a baseline approved over a security-relevant change, or with no recorded reason, and every refused press.
set -uo pipefail
F="${ISAAC_BUTTON_LOG:-${AGENTS_DIR:-/home/agent/agents}/state/isaac-button-approvals.jsonl}"
echo "### isaac button (HCMS /isaac, presses in the last 24 h)"
python3 - "$F" <<'PY' 2>&1
import datetime as dt, json, sys
now, n = dt.datetime.now(), 0
try:
    lines = open(sys.argv[1]).read().splitlines()
except OSError:
    lines = []
for l in lines:
    try:
        e = json.loads(l); at = dt.datetime.fromisoformat(e["at"])
    except (ValueError, KeyError):
        continue
    if now - at > dt.timedelta(hours=24):
        continue
    n += 1
    a = e.get("approval") or {}
    sec = ", ".join(e.get("security") or []) or "none"
    why = "; ".join(e.get("reasons") or []) or "no reason recorded"
    print(f"{e['at']} {e['device']} by {e.get('by')}: {a.get('status')} | security change: {sec} | reason: {why[:200]}")
if not n:
    print("(no presses)")
PY
echo
