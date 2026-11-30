# lib/agentlib.sh -- shared plumbing for the agent run.sh scripts on CT 107.
#
# Source it first thing in an agent's run.sh, then call agent_init:
#     . "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"
#     agent_init
#
# agent_init gives every agent the same base, so none of this is copied into run.sh files:
#   - AGENTS_DIR, AGENT_DIR, AGENT_NAME (the folder name), TODAY, and the agent's own folder as cwd
#   - agent.env sourced (AGENT_ENV overrides the path, for tests)
#   - reports/ logs/ state/ created
#   - RUN_TMP: a private temp dir for this run, removed on exit (replaces fixed /tmp names, so two
#     runs can't clobber each other and nothing is left world-readable in /tmp)
#   - SSH_KEY and SSH_OPTS for RouterOS, NAS and publish connections
#   - one EXIT trap: removes RUN_TMP, then pushes the Uptime Kuma monitor KUMA_PUSH_<AGENT_NAME>
#     (dashes become underscores) with up on exit 0, down otherwise. Set KUMA_STATUS and/or
#     KUMA_MSG before exiting to override (attack-stories reports a flagged story as down).
#     A failed push never changes the agent's exit status.
#
# Other helpers: agent_log, agent_lock, agent_ssh, agent_scp, agent_publish, agent_trim_log.

AGENTS_DIR="${AGENTS_DIR:-/home/agent/agents}"
AGENT_ENV="${AGENT_ENV:-/home/agent/.config/agent.env}"
SSH_KEY="${SSH_KEY:-/home/agent/.ssh/id_ed25519}"
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)

agent_init() {
    AGENT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
    AGENT_NAME="${AGENT_NAME:-$(basename "$AGENT_DIR")}"
    TODAY="$(date +%Y-%m-%d)"
    # shellcheck disable=SC1090
    [ -r "$AGENT_ENV" ] && . "$AGENT_ENV"
    cd "$AGENT_DIR" || exit 1
    mkdir -p reports logs state
    RUN_TMP="$(mktemp -d "${TMPDIR:-/tmp}/${AGENT_NAME}.XXXXXX")" || exit 1
    KUMA_STATUS=""; KUMA_MSG=""
    trap agent__on_exit EXIT
}

agent__on_exit() {
    local rc=$?
    [ -n "${RUN_TMP:-}" ] && rm -rf "$RUN_TMP"
    agent_kuma_push "$rc"
    return "$rc"
}

# agent_kuma_push RC -- push KUMA_PUSH_<NAME>; KUMA_STATUS / KUMA_MSG override the defaults.
agent_kuma_push() {
    local rc="$1" var url status msg
    var="KUMA_PUSH_$(printf '%s' "$AGENT_NAME" | tr 'a-z-' 'A-Z_')"
    url="${!var:-}"
    [ -n "$url" ] || return 0
    status="${KUMA_STATUS:-}"; [ -n "$status" ] || { [ "$rc" -eq 0 ] && status=up || status=down; }
    msg="${KUMA_MSG:-exit $rc}"
    curl -fsS -m 10 -o /dev/null -G "${url%%\?*}" \
        --data-urlencode "status=${status}" --data-urlencode "msg=${msg:0:220}" || true
}

# agent_log MESSAGE -- "<iso time>: [agent] message" on stdout.
agent_log() { echo "$(date -Is): [${AGENT_NAME}] $*"; }

# agent_lock [BUSY_EXIT] -- take state/run.lock or exit BUSY_EXIT (default 0) if a run is going.
agent_lock() {
    exec 9>state/run.lock
    flock -n 9 || { agent_log "previous run still going, skipping"; trap - EXIT; rm -rf "$RUN_TMP"; exit "${1:-0}"; }
}

agent_ssh() { ssh "${SSH_OPTS[@]}" "$@"; }
agent_scp() { scp "${SSH_OPTS[@]}" "$@"; }

# agent_publish FILE REMOTE_NAME -- copy FILE to the Homepage viewer (DIGEST_PUSH_TARGET, the
# write-only rrsync account). Returns non-zero on failure; callers decide whether that matters.
agent_publish() {
    local file="$1" name="$2"
    [ -n "${DIGEST_PUSH_TARGET:-}" ] || return 0
    [ -s "$file" ] || return 0
    if rsync -t --chmod=F644 -e "ssh ${SSH_OPTS[*]}" "$file" "${DIGEST_PUSH_TARGET}:${name}" 2>>logs/publish.log; then
        agent_log "published ${file} to ${DIGEST_PUSH_TARGET}:${name}"
    else
        agent_log "WARNING: could not publish ${file} as ${name}, see logs/publish.log" >&2
        return 1
    fi
}

# agent_trim_log FILE [MAX_LINES] [KEEP_LINES] -- keep a self-written log bounded.
agent_trim_log() {
    local f="$1" max="${2:-20000}" keep="${3:-10000}"
    [ -f "$f" ] && [ "$(wc -l < "$f")" -gt "$max" ] && tail -n "$keep" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
    return 0
}
