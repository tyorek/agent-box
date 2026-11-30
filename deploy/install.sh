#!/bin/bash
# deploy/install.sh TARBALL [--apply] -- install a build on CT 107, as root.
# Without --apply it only checks: unpacks to staging, runs the tests there, and shows which live
# files and crontab lines would change. With --apply it also backs up the live code, installs,
# fixes ownership and modes, installs the rendered crontab and restarts the supervisor if its code
# changed. Runtime data (reports, logs, state, snapshots, incoming, approvals, agent.env) is never
# touched (deploy/runtime-paths). Files on the box that are neither in the build nor runtime data are
# listed as unexpected; --apply --prune-unexpected also removes them (after the backup). The newest
# KEEP_BACKUPS (3) install backups are kept. Rollback: the command printed at the end.
set -euo pipefail
tgz="${1:?usage: install.sh agents-<rev>.tgz [--apply [--prune-unexpected]]}"; apply="${2:-}"; prune="${3:-}"
KEEP_BACKUPS="${KEEP_BACKUPS:-3}"
LIVE=/home/agent/agents; STAGE=/home/agent/agents-staging; BK=/home/agent/agents-backups
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
rev=$(basename "$tgz" .tgz); rm -rf "$STAGE"; mkdir -p "$STAGE" "$BK"
tar xzf "$tgz" -C "$STAGE" --strip-components=1
echo "== tests in staging"; ( cd "$STAGE" && AGENTS_DIR="$STAGE" bash tests/run.sh | tail -1 ) || { echo "tests failed, nothing installed"; exit 1; }
. "$STAGE/deploy/lib.sh"
EXCL=(--exclude-from="$STAGE/deploy/runtime-paths")
echo "== files that would change"; rsync -rcni "${EXCL[@]}" "$STAGE/" "$LIVE/" | grep -v '^\.d' || echo "(none)"
mapfile -t extra < <(unexpected_files "$STAGE" "$LIVE")
echo "== unexpected files on the box (${#extra[@]}; --prune-unexpected removes them)"; [ ${#extra[@]} -eq 0 ] || printf '  %s\n' "${extra[@]}"
echo "== crontab diff"; diff <(crontab -u agent -l 2>/dev/null) <(cd "$STAGE" && AGENTS_DIR="$LIVE" python3 bin/agents crontab) && echo "(no change)" || true
[ "$apply" = "--apply" ] || { echo "dry run only; add --apply to install $rev"; exit 0; }

ts=$(date +%Y%m%d-%H%M%S); backup="$BK/agents-before-$rev-$ts.tgz"
tar czf "$backup" -C "$LIVE" --exclude=reports --exclude=logs --exclude=state --exclude=snapshots \
    --exclude=incoming --exclude=approvals --exclude=__pycache__ . ; crontab -u agent -l > "$backup.crontab" 2>/dev/null || true
before=$(sha256sum "$LIVE/supervisor/server.py" 2>/dev/null | cut -c1-64 || true)
rsync -rc "${EXCL[@]}" "$STAGE/" "$LIVE/"
if [ "$prune" = "--prune-unexpected" ]; then for f in "${extra[@]}"; do rm -f -- "$LIVE/$f" && echo "removed $f"; done; fi
prune_backups "$BK" "$KEEP_BACKUPS"
chown -R agent:agent "$LIVE"; chmod 755 "$LIVE"/*/run.sh "$LIVE"/bin/* "$LIVE"/supervisor/bin/* "$LIVE"/mikrotik-audit/bin/* "$LIVE"/daily-digest/*.sh
(cd "$LIVE" && python3 bin/agents crontab) | crontab -u agent -
echo "$rev $(date -Is)" > "$LIVE/DEPLOYED"
after=$(sha256sum "$LIVE/supervisor/server.py" | cut -c1-64)
# Bootstrap only: a rebuilt box gets the supervisor unit from the repo; an existing unit is never replaced.
if [ ! -e /etc/systemd/system/supervisor-chat.service ]; then
    install -m 644 "$LIVE/supervisor/supervisor-chat.service" /etc/systemd/system/supervisor-chat.service
    systemctl daemon-reload && systemctl enable --now supervisor-chat.service && echo "installed supervisor-chat.service"
fi
if [ "$before" != "$after" ]; then
    unit=$(systemctl list-units --type=service --all --no-legend | awk '{print $1}' | grep -m1 -E '^(lab-)?supervisor' || true)
    if [ -n "$unit" ]; then systemctl restart "$unit" && echo "restarted $unit"; else echo "WARNING: server.py changed; restart the supervisor service by hand"; fi
fi
echo "installed $rev. Rollback: tar xzf $backup -C $LIVE && crontab -u agent $backup.crontab"
