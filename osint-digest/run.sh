#!/bin/bash
# osint-digest -- nightly cross-outlet US policy digest + trending world stories, written by the
# local model (see AGENTS.md and osint.py). Schedule in agents.json (04:30, retries 10:30 and 16:30).
# Each run: 1) re-audit held reports of the last 3 days (a Grok usage limit or login problem clears
# on its own); 2) write today's digest only if there is none yet, published or held; 3) publish the
# newest audited report. The supervisor chat can start it too (agents.json supervisor.runnable).
set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
agent_lock 1
agent_log "start"
AUDIT=../osint-audit/audit.py
rc=0; changed=""

# 1. Retry held audits. Exit 2 = held again (the report goes back to reports/.held/).
cutoff=$(date -d "-3 days" +%F)
for held in reports/.held/????-??-??.md; do
    [ -e "$held" ] || continue
    d=$(basename "$held" .md); raw="reports/.raw/$d.json"
    [[ "$d" > "$cutoff" ]] && [ -s "$raw" ] || continue
    agent_log "re-auditing held report $d"
    mv "$held" "reports/$d.md"
    if python3 "$AUDIT" "reports/$d.md" "$raw"; then changed=1; else r=$?; rc=$r; fi
done

# 2. Today's digest, unless one already exists (published, recovered above, or still held).
REPORT="reports/$TODAY.md"
if [ -s "$REPORT" ] || [ -e "reports/.held/$TODAY.md" ]; then
    agent_log "today's digest already exists; not running the local model"
else
    python3 ./osint.py; r=$?
    if [ "$r" -ne 0 ]; then
        rc=$r
        [ "$r" -eq 3 ] && KUMA_MSG="local model not on the GPU (CPU fallback); stopped early, retried on the next run"
    elif [ -s "$REPORT" ]; then
        # Grok audit gate: nothing the local model wrote is published until Grok has checked it.
        if python3 "$AUDIT" "$REPORT" "reports/.raw/$TODAY.json"; then changed=1; else r=$?; rc=$r; fi
    fi
fi

# Have Qwen4 (CT 210) write a compact first-draft X + Facebook roundup from the audited digest
# (draft_roundup.py -> reports/roundup-D.json, hard-capped at 3,300 bytes so Dani's webhook wake
# never truncates it), then POST that JSON to Dani's roundup webhook. Dani verifies/edits it and
# asks the admin for approval. Runs only on the changed=1 path below. Skips silently unless both
# DANI_ROUNDUP_WEBHOOK_URL and DANI_ROUNDUP_WEBHOOK_SECRET are set in agent.env. The secret goes to
# python3 via the environment, never on a command line. A failed draft or POST only warns and never
# changes the exit code.
dani_roundup_webhook() {
    local file="$1" out rc d draft
    [ -n "${DANI_ROUNDUP_WEBHOOK_URL:-}" ] && [ -n "${DANI_ROUNDUP_WEBHOOK_SECRET:-}" ] || return 0
    [ -s "$file" ] || { agent_log "WARNING: Dani roundup webhook skipped, ${file} is missing or empty" >&2; return 0; }
    d=$(basename "$file" .md); draft="reports/roundup-${d}.json"
    rm -f "$draft"
    if ! python3 ./draft_roundup.py "$file" --out "$draft" >/dev/null 2>"$draft.err"; then
        agent_log "WARNING: Qwen roundup draft failed for ${d}; Dani webhook not sent ($(tail -1 "$draft.err" 2>/dev/null))" >&2
        rm -f "$draft.err"; return 0
    fi
    rm -f "$draft.err"
    [ -s "$draft" ] || { agent_log "WARNING: Qwen roundup draft ${draft} is missing or empty; Dani webhook not sent" >&2; return 0; }
    out=$(DANI_ROUNDUP_WEBHOOK_URL="$DANI_ROUNDUP_WEBHOOK_URL" DANI_ROUNDUP_WEBHOOK_SECRET="$DANI_ROUNDUP_WEBHOOK_SECRET" \
        python3 - "$draft" 2>&1 <<'PY'
import os, sys, urllib.error, urllib.request
path = sys.argv[1]
url = os.environ["DANI_ROUNDUP_WEBHOOK_URL"]
secret = os.environ["DANI_ROUNDUP_WEBHOOK_SECRET"]
with open(path, "rb") as f:
    body = f.read().strip()
if len(body) > 3300:
    print(f"payload is {len(body)} bytes, over the 3300-byte cap; not sent"); sys.exit(1)
req = urllib.request.Request(url, data=body, method="POST", headers={
    "Content-Type": "application/json", "Authorization": "Bearer " + secret})
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        print("HTTP", r.status)
except urllib.error.HTTPError as e:
    print("HTTP", e.code, e.reason); sys.exit(1)
except Exception as e:
    print(type(e).__name__ + ":", str(getattr(e, "reason", e))); sys.exit(1)
PY
    ); rc=$?
    out=${out//"$DANI_ROUNDUP_WEBHOOK_SECRET"/[redacted]}
    if [ "$rc" -eq 0 ]; then
        agent_log "Dani roundup webhook: sent $(basename "$draft") ($(wc -c < "$draft" | tr -d " ") bytes, $out)"
    else
        agent_log "WARNING: Dani roundup webhook failed for $(basename "$draft") ($out)" >&2
        return 1
    fi
}

# 3. Publish the newest audited report to the Homepage "News digest" tile. A failed push only warns.
latest=$(ls reports/????-??-??.md 2>/dev/null | sort | tail -1)
[ -n "$changed" ] && [ -n "$latest" ] && { agent_publish "$latest" news.md || true; dani_roundup_webhook "$latest" || true; }
# Retry a missed Dani roundup: if today's audited report is published but its roundup JSON was
# never written (Qwen draft failed or timed out), draft and send it on this run instead of losing it.
if [ -z "$changed" ] && [ -s "reports/$TODAY.md" ] && [ ! -e "reports/.held/$TODAY.md" ]         && [ ! -s "reports/roundup-$TODAY.json" ]         && [ -n "${DANI_ROUNDUP_WEBHOOK_URL:-}" ] && [ -n "${DANI_ROUNDUP_WEBHOOK_SECRET:-}" ]; then
    agent_log "roundup-$TODAY.json missing for the published digest; retrying the Qwen draft and Dani webhook"
    dani_roundup_webhook "reports/$TODAY.md" || true
fi

if [ "$rc" -eq 2 ] && [ -z "${KUMA_MSG:-}" ]; then
    kind=$(tail -1 "$(dirname "$AUDIT")/audit-log.jsonl" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("kind","content"))' 2>/dev/null)
    KUMA_MSG="held for audit (${kind:-unknown}); retried on the next run"
fi
exit "$rc"
