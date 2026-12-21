#!/bin/bash
# daily-digest/run.sh
# Once a day: collects Proxmox health, DNS resolver health (Technitium stats,
# direct probes, the router's DNS fallback state) and the last 24 hours of the
# other agents' reports and run logs into one input file, then has the model write
# a single morning digest. Which agents are rolled up comes from agents.json
# (bin/agents digest). Each collector fails independently: a failure is
# written into the input as an ERROR line instead of stopping the script, so
# the digest reports the gap.
#
# Expects in /home/agent/.config/agent.env:
#   PROXMOX_URL, PROXMOX_TOKEN_ID, PROXMOX_TOKEN_SECRET  (PVEAuditor token, privsep)
#   TECHNITIUM_BUAUTH_TOKEN, TECHNITIUM_PRIMENODE_TOKEN (view-only dashboard users)
#   MIKROTIK_HOST                                       (router, for DNS fallback state)
# Needs: curl, jq, dig (bind9-dnsutils), ssh, and the agent's existing SSH key.

set -uo pipefail
. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
agent_init
REPORT="reports/digest-${TODAY}.md"
INPUT="$RUN_TMP/input.md"

# Technitium servers: name  ip  token-variable-in-agent.env
TECHNITIUM=(
    "buauth 10.20.0.9 TECHNITIUM_BUAUTH_TOKEN"
    "primenodetls 192.168.15.9 TECHNITIUM_PRIMENODE_TOKEN"
)

# Direct DNS probes from the agent box: resolver-ip  name.
# Edit to taste; AGENTS.md says what result each one should give.
PROBES=(
    "192.168.15.9 example.com"
    "192.168.15.9 dc01.ad.example.com"
    "10.20.0.9 example.com"
)

collect() {
echo "# Daily digest input -- collected $(date -Is)"
echo

# ---------------------------------------------------------------- Proxmox
echo "## Proxmox"
local res
# -k: Proxmox serves its self-signed certificate on the management VLAN.
if res=$(curl -sk -m 20 -f \
        -H "Authorization: PVEAPIToken=${PROXMOX_TOKEN_ID}=${PROXMOX_TOKEN_SECRET}" \
        "${PROXMOX_URL}/api2/json/cluster/resources"); then
    echo "### Node"
    echo '```'
    jq -r '.data[] | select(.type=="node")
        | [.node, .status,
           "cpu=\((.cpu//0)*100|floor)%",
           "mem=\((.mem//0)/1073741824|floor)/\((.maxmem//0)/1073741824|floor)GiB",
           "rootfs=\((.disk//0)/1073741824|floor)/\((.maxdisk//0)/1073741824|floor)GiB",
           "uptime_days=\((.uptime//0)/86400|floor)"] | @tsv' <<<"$res"
    echo '```'
    echo "### Guests (VMs and containers)"
    echo '```'
    jq -r '.data[] | select(.type=="qemu" or .type=="lxc")
        | [.vmid, .type, .name, .status,
           "cpu=\((.cpu//0)*100|floor)%",
           "mem=\(((.mem//0)/1073741824*10|floor)/10)/\(((.maxmem//0)/1073741824*10|floor)/10)GiB",
           "disk=\(if (.maxdisk//0) > 0 then "\((.disk//0)*100/.maxdisk|floor)%" else "n/a" end)",
           "uptime_hours=\((.uptime//0)/3600|floor)"] | @tsv' <<<"$res" | sort -n
    echo '```'
    echo "### Storage"
    echo '```'
    jq -r '.data[] | select(.type=="storage")
        | [.storage, .status,
           "used=\(if (.maxdisk//0) > 0 then "\((.disk//0)*100/.maxdisk|floor)%" else "n/a" end)",
           "size=\((.maxdisk//0)/1073741824|floor)GiB"] | @tsv' <<<"$res"
    echo '```'
else
    echo "ERROR: Proxmox API request failed (curl exit $?)"
fi
echo

# ------------------------------------------------- Proxmox backups (vzdump)
# Recent vzdump tasks from the same read-only PVEAuditor token, so a failed guest backup
# (e.g. 2026-12-20 "job errors", VM 106) shows up in the digest with its ERROR lines.
echo "## Proxmox backups (vzdump)"
pve_node=$(jq -r '[.data[]? | select(.type=="node") | .node][0] // "pve"' <<<"${res:-}" 2>/dev/null)
[ -n "$pve_node" ] && [ "$pve_node" != null ] || pve_node=pve
tasks=
if [ -n "${PROXMOX_URL:-}" ] && tasks=$(curl -sk -m 20 -f \
        -H "Authorization: PVEAPIToken=${PROXMOX_TOKEN_ID:-}=${PROXMOX_TOKEN_SECRET:-}" \
        "${PROXMOX_URL}/api2/json/nodes/${pve_node}/tasks?typefilter=vzdump&limit=5&source=all") && jq -e '.data | type == "array"' <<<"$tasks" >/dev/null 2>&1; then
    echo '```'
while IFS=$'\t' read -r bs be bst; do
        printf '%s -> %s CT  status=%s\n' "$(date -d "@$bs" '+%Y-%m-%d %H:%M')" "$( [ "$be" = running ] && echo running || date -d "@$be" '+%H:%M')" "$bst"
    done < <(jq -r '.data | sort_by(.starttime) | reverse | .[] | [.starttime, (.endtime // "running"), (.status // "running")] | @tsv' <<<"$tasks")
    echo '```'
    latest=$(jq -c '.data | sort_by(.starttime) | reverse | .[0] // empty' <<<"$tasks")
    if [ -z "$latest" ]; then
        echo "No vzdump tasks found."
    else
        lstatus=$(jq -r '.status // "running"' <<<"$latest")
        lupid=$(jq -r '.upid' <<<"$latest")
        if [ "$lstatus" != OK ] && [ "$lstatus" != running ]; then
            echo "Latest vzdump task finished with status: $lstatus. ERROR lines from its task log:"
            echo '```'
            if tlog=$(curl -sk -m 20 -f -G --data-urlencode 'limit=5000' \
                    -H "Authorization: PVEAPIToken=${PROXMOX_TOKEN_ID:-}=${PROXMOX_TOKEN_SECRET:-}" \
                    "${PROXMOX_URL}/api2/json/nodes/${pve_node}/tasks/${lupid}/log"); then
                jq -r '.data[].t' <<<"$tlog" | grep -E '(^|[[:space:]])ERROR:' | head -n 20 || echo "(no ERROR lines in the task log)"
            else
                echo "ERROR: could not read the vzdump task log (curl exit $?)"
            fi
            echo '```'
        fi
    fi
else
    echo "ERROR: Proxmox vzdump task list request failed"
fi
echo

# ---------------------------------------------------------------- DNS
echo "## DNS"
echo "### Technitium stats (last 24 hours)"
local entry name ip tokvar tok status
for entry in "${TECHNITIUM[@]}"; do
    read -r name ip tokvar <<<"$entry"
    tok="${!tokvar:-}"
    echo "#### $name ($ip)"
    if [ -z "$tok" ]; then
        echo "ERROR: $tokvar not set in agent.env"
        continue
    fi
    # Token in the POST body, not the URL, so it stays out of URLs and access logs.
    if res=$(curl -s -m 20 -f -X POST "http://${ip}:5380/api/dashboard/stats/get" \
            --data-urlencode "token=${tok}" --data-urlencode "type=LastDay"); then
        status=$(jq -r '.status // "unparseable"' <<<"$res" 2>/dev/null || echo unparseable)
        if [ "$status" = "ok" ]; then
            echo '```json'
            jq '.response | {stats,
                topClients: ((.topClients // [])[:5]),
                topDomains: ((.topDomains // [])[:10]),
                topBlockedDomains: ((.topBlockedDomains // [])[:10])}' <<<"$res"
            echo '```'
        else
            echo "ERROR: Technitium API returned status: $status"
        fi
    else
        echo "ERROR: Technitium API request failed (curl exit $?)"
    fi
done
echo

echo "### Direct probes from the agent box (A record, 2 s timeout, 1 try)"
echo '```'
if command -v dig >/dev/null; then
    local p server qname out answers qtime
    for p in "${PROBES[@]}"; do
        read -r server qname <<<"$p"
        out=$(dig @"$server" "$qname" A +time=2 +tries=1 2>&1)
        status=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out" | head -n1)
        answers=$(sed -n 's/.*ANSWER: \([0-9]*\).*/\1/p' <<<"$out" | head -n1)
        qtime=$(sed -n 's/.*Query time: \([0-9]*\) msec.*/\1/p' <<<"$out" | head -n1)
        printf '%s\t%s\tstatus=%s\tanswers=%s\ttime_ms=%s\n' \
            "$server" "$qname" "${status:-NO_RESPONSE}" "${answers:--}" "${qtime:--}"
    done
else
    echo "ERROR: dig is not installed on the agent box; probes skipped"
fi
echo '```'
echo

echo "### Router DNS fallback state (print terse; an X flag means disabled)"
echo '```'
if out=$(agent_ssh "agent@${MIKROTIK_HOST}" \
        '/ip firewall nat print terse where comment~"DNS redirect"; /ipv6 firewall nat print terse where comment~"DNS redirect"; /ip firewall filter print terse where comment~"DNS fallback block"; /ipv6 firewall filter print terse where comment~"DNS fallback block"' 2>&1); then
    tr -d '\r' <<<"$out"
else
    echo "ERROR: could not read the router over SSH:"
    tr -d '\r' <<<"$out" | tail -n 3
fi
echo '```'
echo

# ---------------------------------------------------------------- other agents (agents.json)
echo "## Other agents (last 24 hours)"
local agent lines reports collector f found
while read -r agent lines reports collector; do
    if [ "$collector" != "-" ]; then
        "./$collector"
        continue
    fi
    echo "### $agent"
    echo "#### Run log (last $lines lines of logs/cron.log)"
    echo '```'
    tail -n "$lines" "$AGENTS_DIR/$agent/logs/cron.log" 2>&1
    echo '```'
    if [ "$reports" = 1 ]; then
        found=0
        while IFS= read -r f; do
            found=1
            echo "#### Report: $(basename "$f")"
            echo '````'
            head -c 6000 "$f"
            echo
            echo '````'
        done < <(find "$AGENTS_DIR/$agent/reports" -maxdepth 1 -name '*.md' -mmin -1440 2>/dev/null | sort)
        [ "$found" -eq 0 ] && echo "No reports written in the last 24 hours."
    fi
    echo
done < <("$AGENTS_DIR/bin/agents" digest)
echo
echo "## Open alarm acks (pending or active review; agent:alarm, status, since, note)"
echo '```'
"$AGENTS_DIR/bin/ack" list --open 2>&1 | grep . || echo "(none)"
echo '```'
}

gather() { collect; ./collect-isaac-button.sh; ./collect-nas.sh; ./collect-unbound.sh; }
# --collect-only: print the input to stdout (the supervisor's live snapshot); no report, no Kuma push.
if [ "${1:-}" = "--collect-only" ]; then KUMA_PUSH_DAILY_DIGEST=""; gather; exit 0; fi
gather > "$INPUT"

agent_log "collected $(wc -c < "$INPUT") bytes of input, writing ${REPORT}"
"$AGENTS_DIR/bin/llm-report" \
  --input "$INPUT" \
  --report "$REPORT" \
  --task "Write today's daily digest per AGENTS.md from the collected input." \
  --ok-verdict "All clear" \
  --no-escalate-on-flag

if [ -s "$REPORT" ]; then
    agent_log "digest written to ${REPORT}"
else
    agent_log "no digest written, see logs/run.log" >&2
    exit 1
fi

# Publish the digest to the Homepage container's viewer (write-only rrsync account).
# A failed publish only warns; the viewer's stale marker shows it.
agent_publish "$REPORT" digest.md || true
