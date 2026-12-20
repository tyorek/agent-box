#!/bin/bash
# Run as root ON THE WAZUH MANAGER (192.168.5.12) to let CT 107 test and deploy isaac's alert-only Wazuh rules
# (lab-automation-plan 0034, 0008 decision 14). Dry run by default; --apply changes the host.
#
#   setup-isaac-rules-access.sh --pubkey /path/id_isaac_wazuh.pub [--from 192.168.99.3] [--apply]
#
# Creates the system user isaac-rules, installs the forced command /usr/local/sbin/isaac-rules-wazuh (run through sudo
# for exactly two verbs) and an ssh wrapper, and adds the key as `restrict,from=<CT 107>,command=wrapper`. The key can
# do nothing else: no shell, no pty, no forwarding. Prints the host key fingerprint to compare with the one CT 107 sees
# before it is pinned in known_hosts_isaac_wazuh. Existing authorized_keys is backed up first.
set -euo pipefail
FROM=192.168.99.3; PUB=""; APPLY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --pubkey) PUB="$2"; shift 2;;
        --from) FROM="$2"; shift 2;;
        --apply) APPLY=1; shift;;
        *) echo "usage: $0 --pubkey FILE [--from IP] [--apply]"; exit 2;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -r "$PUB" ] || { echo "--pubkey FILE is required"; exit 2; }
[ "$(wc -l < "$PUB")" -eq 1 ] && grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]+( .*)?$' "$PUB" || { echo "pubkey must be one ssh-ed25519 line"; exit 2; }
echo "$FROM" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || { echo "--from must be one IPv4 address"; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "$HERE/isaac-rules-wazuh" ] || { echo "isaac-rules-wazuh must sit next to this script"; exit 1; }
[ -x /var/ossec/bin/wazuh-logtest ] || { echo "no /var/ossec/bin/wazuh-logtest: this is not the Wazuh manager"; exit 1; }
HOME_DIR=/home/isaac-rules
KEY="$(cut -d' ' -f1,2 "$PUB")"
LINE="restrict,from=\"$FROM\",command=\"/usr/local/sbin/isaac-rules-ssh\" $KEY isaac-rules@ct107"
run() { if [ "$APPLY" -eq 1 ]; then "$@"; else echo "DRY: $*"; fi; }
echo "host key to compare out of band:"; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
id isaac-rules >/dev/null 2>&1 || run useradd --system --create-home --home-dir "$HOME_DIR" --shell /bin/sh isaac-rules
run install -m 0755 -o root -g root "$HERE/isaac-rules-wazuh" /usr/local/sbin/isaac-rules-wazuh
if [ "$APPLY" -eq 1 ]; then
    cat > /usr/local/sbin/isaac-rules-ssh <<'W'
#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
    test-wazuh|deploy-wazuh) exec sudo -n /usr/local/sbin/isaac-rules-wazuh "$SSH_ORIGINAL_COMMAND";;
    *) echo "verb not allowed"; exit 126;;
esac
W
    chmod 0755 /usr/local/sbin/isaac-rules-ssh
    S=/etc/sudoers.d/isaac-rules; T="$(mktemp)"
    printf 'isaac-rules ALL=(root) NOPASSWD: /usr/local/sbin/isaac-rules-wazuh test-wazuh, /usr/local/sbin/isaac-rules-wazuh deploy-wazuh\n' > "$T"
    visudo -cf "$T" >/dev/null && install -m 0440 -o root -g root "$T" "$S"; rm -f "$T"
    install -d -m 0700 -o isaac-rules -g isaac-rules "$HOME_DIR/.ssh"
    AK="$HOME_DIR/.ssh/authorized_keys"
    [ -f "$AK" ] && cp -p "$AK" "$AK.bak-$(date +%Y%m%d-%H%M%S)"
    printf '%s\n' "$LINE" > "$AK"; chown isaac-rules:isaac-rules "$AK"; chmod 0600 "$AK"
    echo "installed. authorized_keys line:"; sed 's/ssh-ed25519 [^ ]*/ssh-ed25519 <key>/' "$AK"
else
    echo "DRY: install /usr/local/sbin/isaac-rules-ssh, /etc/sudoers.d/isaac-rules (two pinned verbs), $HOME_DIR/.ssh/authorized_keys:"
    echo "DRY: $LINE" | sed 's/ssh-ed25519 [^ ]*/ssh-ed25519 <key>/'
fi
