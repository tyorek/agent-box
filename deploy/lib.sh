# deploy/lib.sh -- helpers for deploy/install.sh, kept apart so tests/test_deploy.sh can call them.

# unexpected_files STAGE LIVE: files in LIVE that the build doesn't have and that aren't runtime data
# (deploy/runtime-paths). These are leftovers: old backups, hand-made copies, files a commit removed.
unexpected_files() {
    rsync -rni --delete --exclude-from="$1/deploy/runtime-paths" "$1/" "$2/" | sed -n 's/^\*deleting  *//p' | grep -v '/$' || true
}

# supervisor_code DIR: hash of everything the long-running supervisor loads, so a change restarts it.
supervisor_code() {
    cat "$1/supervisor/server.py" "$1"/lib/*.py "$1/agents.json" 2>/dev/null | sha256sum | cut -c1-64
}

# prune_backups DIR KEEP: keep the newest KEEP install backups (agents-before-*.tgz and their .crontab).
prune_backups() {
    local f
    ls -1t "$1"/agents-before-*.tgz 2>/dev/null | tail -n +"$(( $2 + 1 ))" | while IFS= read -r f; do
        rm -f -- "$f" "$f.crontab"; echo "pruned $(basename "$f")"
    done
}
