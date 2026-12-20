#!/bin/bash
# deploy/setup-hcms-button-access.sh PUBKEYFILE -- on CT 107, as root: let CT 120 (HCMS) run the /isaac button (0035).
# Adds ONE line to the agent user's authorized_keys, from 192.168.99.12 only, restricted, forced to bin/isaac-button.
# Idempotent: an earlier line with the comment hcms-isaac-button is replaced. Rollback: delete that line.
set -euo pipefail
keyfile="${1:?usage: setup-hcms-button-access.sh PUBKEYFILE (an ed25519 public key made on CT 120)}"
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
key="$(head -n1 "$keyfile" | awk '{print $1" "$2}')"
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+$ ]] || { echo "not an ed25519 public key"; exit 2; }
cmd=/home/agent/agents/bin/isaac-button
[ -x "$cmd" ] || { echo "$cmd is missing or not executable: deploy the agents build first"; exit 1; }
ak=/home/agent/.ssh/authorized_keys
install -d -m 0700 -o agent -g agent /home/agent/.ssh; touch "$ak"
grep -v ' hcms-isaac-button$' "$ak" > "$ak.new" || true
printf 'restrict,from="192.168.99.12",command="%s" %s hcms-isaac-button\n' "$cmd" "$key" >> "$ak.new"
install -m 0600 -o agent -g agent "$ak.new" "$ak"; rm -f "$ak.new"
echo "hcms-isaac-button key installed for agent: from 192.168.99.12, forced to $cmd"
