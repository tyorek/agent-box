#!/bin/bash
# mikrotik-audit/run.sh
# Nightly config audit. For each device: fetch today's config, keep it as a snapshot, diff it
# against the last good snapshot (normalized so noise doesn't count), and only when something
# changed have llm-report write a security-focused summary. One device's failure doesn't stop
# the others; any failure makes the run exit 1 (Kuma shows down).
#
# Devices:
#   RouterOS: the RB5009 and AG01-AG03 (AG01/AG02 CRS305, AG03 hEX S). Each exports
#     <prefix>-<date>.rsc nightly; pulled over SFTP as `agent` (agent-ro group, ftp policy allowed,
#     key auth). Hosts come from agent.env: MIKROTIK_HOST, AG01_HOST, AG02_HOST, AG03_HOST.
#   fw-edge (OPNsense, since 2026-11-02): pushes /conf/config.xml into incoming/ at 02:05 over a
#     forced-command key (bin/receive-fw-config). Snapshots stay 0600 (they hold secrets) and are
#     pruned after 180 days; the model only sees a diff passed through bin/redact-opnsense.
# HCMS (CT 120) link, RouterOS only: no diff -> no HCMS backup (HCMS's own nightly MikroTik
#   schedule is off). A diff -> bin/hcms-baseline asks HCMS for a backup. The triage verdict gates
#   the baseline: only "No security-relevant changes" makes the backup the new approved baseline;
#   a flagged or missing report stores the backup but leaves approval to a human in HCMS, where the
#   device then shows drift. If HCMS fails, state/<dev>-hcms-pending (date, auto|review, report)
#   stays and every later run retries, so a missed backup can't be lost behind a no-change day;
#   review is sticky until that backup is taken. Unset HCMS_URL = link off.
# AUDIT_ONLY=fw-edge skips the RouterOS devices.

set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init

SSH_USER="agent"

# name  host_env_var  remote_file_prefix
ROUTEROS=(
    "rtr-homelab MIKROTIK_HOST rtr-backup-"
    "ag01-homelab AG01_HOST ag01-backup-"
    "ag02-homelab AG02_HOST ag02-backup-"
    "ag03-homelab AG03_HOST ag03-backup-"
)

ROUTEROS_TASK='Summarize what changed in this MikroTik RouterOS config diff for device %s (unified diff, old=%s, new=%s) and flag anything security-relevant -- new/changed firewall rules, user/policy changes, exposed services, DNS or NAT changes.'
OPNSENSE_TASK='Summarize what changed in this OPNsense config.xml diff for the edge firewall %s (unified diff, old=%s, new=%s; secret values are shown as [REDACTED:hash], a changed hash means that secret changed) and flag anything security-relevant -- new/changed firewall, NAT or alias entries, users/API keys, services or ports exposed on WAN, GUI/SSH access, IDS, VPN or DNS changes.'

# ---- normalizers: stdin -> stdout, what the diff compares ---------------------------------
normalize_routeros() { sed -E '1,3s/^# [0-9-]+ [0-9:]+ by RouterOS/# by RouterOS/'; }
normalize_opnsense() { bin/redact-opnsense; }

# ---- fetchers: put today's config at snapshots/<device>/<prefix><today><ext> ---------------
fetch_routeros() {   # DEVICE HOST_VAR PREFIX
    local dev="$1" host="${!2:-}" prefix="$3"
    [ -n "$host" ] || { agent_log "[$dev] skipped, $2 not set in agent.env" >&2; return 1; }
    agent_scp "${SSH_USER}@${host}:${prefix}${TODAY}.rsc" "snapshots/${dev}/${prefix}${TODAY}.rsc" \
        2>"logs/${dev}-fetch-error.txt" \
        || { agent_log "[$dev] failed to pull ${prefix}${TODAY}.rsc from ${host}, see logs/${dev}-fetch-error.txt" >&2; return 1; }
}

fetch_opnsense() {   # DEVICE
    local dev="$1" in="incoming/fw-edge-config.xml" age
    [ -s "$in" ] || { agent_log "[$dev] no config pushed from OPNsense yet (${in} missing)" >&2; return 1; }
    age=$(( $(date +%s) - $(stat -c %Y "$in") ))
    if [ "$age" -gt 93600 ]; then
        agent_log "[$dev] last config push is $((age / 3600)) h old, the OPNsense push job may be failing" >&2
        return 1
    fi
    cp "$in" "snapshots/${dev}/fw-edge-config-${TODAY}.xml"
    find "snapshots/${dev}" -name 'fw-edge-config-*.xml' -mtime +180 -delete
}

# ---- the one comparison flow every device goes through -------------------------------------
# audit DEVICE PREFIX EXT NORMALIZER TASK_TEMPLATE [HCMS_HOST]  (today's snapshot must already be fetched)
audit() {
    local dev="$1" prefix="$2" ext="$3" norm="$4" task="$5" hcms_host="${6:-}"
    local state="state/${dev}-last-pulled.txt" new="snapshots/${dev}/${prefix}${TODAY}${ext}"
    local prev_date prev diff report

    if [ ! -s "$state" ]; then
        echo "$TODAY" > "$state"; agent_log "[$dev] first run, nothing to diff against yet"; return 0
    fi
    prev_date=$(cat "$state"); prev="snapshots/${dev}/${prefix}${prev_date}${ext}"
    if [ ! -f "$prev" ]; then
        agent_log "[$dev] previous snapshot ${prev} missing locally, resetting baseline to today"
        echo "$TODAY" > "$state"; return 0
    fi

    diff="$RUN_TMP/${dev}.diff"
    if diff -u --label "$prev" --label "$new" <($norm < "$prev") <($norm < "$new") > "$diff"; then
        agent_log "[$dev] no config changes since ${prev_date}"
        echo "$TODAY" > "$state"; return 0
    fi

    report="reports/${dev}-$(date -u +%Y-%m-%dT%H%MZ).md"
    agent_log "[$dev] config changed since ${prev_date}, running triage -> ${report}"
    # shellcheck disable=SC2059
    "$AGENTS_DIR/bin/llm-report" --input "$diff" --report "$report" \
        --task "$(printf "$task" "$dev" "$prev_date" "$TODAY")" \
        --ok-verdict "No security-relevant changes" \
        || agent_log "[$dev] no report written for this diff, see logs/run.log" >&2
    echo "$TODAY" > "$state"
    [ -n "$hcms_host" ] || return 0
    local mode=review pending="state/${dev}-hcms-pending"
    report_ok "$report" && mode=auto
    # a change still waiting for review is in the next backup too: never auto-approve over it
    [ -f "$pending" ] && [ "$(awk '{print $2}' "$pending")" != auto ] && mode=review
    echo "$TODAY $mode $report" > "$pending"
    return 0
}

# report_ok REPORT: true only if the report exists and its verdict line is the all-clear.
report_ok() {
    [ -s "$1" ] || return 1
    python3 - "$1" "$AGENTS_DIR/lib" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from llmreport import is_ok, verdict_line
sys.exit(0 if is_ok(verdict_line(open(sys.argv[1], encoding="utf-8").read()), ["No security-relevant changes"]) else 1)
PY
}

# hcms_sync DEVICE HOST: if a changed config is still waiting for its HCMS baseline, take it now.
hcms_sync() {
    local dev="$1" host="$2" pending="state/${dev}-hcms-pending" out rc mode flag=()
    [ -f "$pending" ] || return 0
    mode=$(awk '{print $2}' "$pending"); [ "$mode" = auto ] || flag=(--review)
    if [ -z "${HCMS_URL:-}" ]; then
        agent_log "[$dev] HCMS_URL not set, config change not sent to HCMS"; rm -f "$pending"; return 0
    fi
    # agent.env is sourced, not exported: hand the helper only what it needs.
    out=$(HCMS_URL="$HCMS_URL" HCMS_USER="${HCMS_USER:-}" HCMS_PASSWORD="${HCMS_PASSWORD:-}" \
          "$AGENTS_DIR/mikrotik-audit/bin/hcms-baseline" "${flag[@]}" "$dev" "$host" 2>&1); rc=$?
    if [ "$rc" -eq 0 ]; then
        agent_log "[$dev] $out"; rm -f "$pending"; return 0
    fi
    agent_log "[$dev] HCMS backup not taken (change from $(awk '{print $1}' "$pending")), will retry next run: $out" >&2
    return 1
}

STATUS=0
if [ "${AUDIT_ONLY:-}" != "fw-edge" ]; then
    for entry in "${ROUTEROS[@]}"; do
        read -r dev hostvar prefix <<< "$entry"
        mkdir -p "snapshots/${dev}"
        { fetch_routeros "$dev" "$hostvar" "$prefix" \
          && audit "$dev" "$prefix" .rsc normalize_routeros "$ROUTEROS_TASK" "${!hostvar}"; } || STATUS=1
        [ -n "${!hostvar:-}" ] && { hcms_sync "$dev" "${!hostvar}" || STATUS=1; }
    done
fi
# fw-edge snapshots hold secrets: keep everything this subshell writes 0600.
( umask 077; mkdir -p snapshots/fw-edge
  fetch_opnsense fw-edge && audit fw-edge fw-edge-config- .xml normalize_opnsense "$OPNSENSE_TASK" ) || STATUS=1

exit "$STATUS"
