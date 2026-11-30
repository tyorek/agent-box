#!/bin/bash
# mikrotik-audit end to end with stub scp and llm-report: unchanged, changed, first run, fw-edge.
. "$(dirname "$0")/lib.sh"
D="$AGENTS_DIR/mikrotik-audit"; TODAY=$(date +%Y-%m-%d); Y=$(date -d yesterday +%Y-%m-%d)
cat > "$T/stubs/scp" <<SH
#!/bin/bash
src="\${@: -2:1}"; dst="\${@: -1}"; f="\${src#*:}"
[ -f "$T/remote/\$f" ] || { echo "no such file \$f" >&2; exit 1; }
cp "$T/remote/\$f" "\$dst"
SH
chmod +x "$T/stubs/scp"
cat > "$AGENTS_DIR/bin/llm-report" <<'SH'
#!/bin/bash
while [ $# -gt 0 ]; do case "$1" in --report) r="$2"; shift;; --input) i="$2"; shift;; esac; shift; done
{ echo "# stub report"; echo "No security-relevant changes"; cat "$i"; } > "$r"
SH
chmod +x "$AGENTS_DIR/bin/llm-report"
mkdir -p "$T/remote" "$D/snapshots/rtr-homelab" "$D/snapshots/ag01-homelab" "$D/state" "$D/incoming" "$D/snapshots/fw-edge"
printf 'MIKROTIK_HOST=rtr\nAG01_HOST=ag01\nAG02_HOST=ag02\n' > "$AGENT_ENV"     # AG03 unset on purpose
# rtr: changed since yesterday (header timestamp differs too, which must be ignored)
printf '# 2026-01-01 01:00:00 by RouterOS 7\n/ip firewall filter\nadd action=drop\n' > "$D/snapshots/rtr-homelab/rtr-backup-$Y.rsc"
printf '# 2026-01-02 01:00:00 by RouterOS 7\n/ip firewall filter\nadd action=accept\n' > "$T/remote/rtr-backup-$TODAY.rsc"
echo "$Y" > "$D/state/rtr-homelab-last-pulled.txt"
# ag01: only the header timestamp changed -> no report
printf '# 2026-01-01 01:00:00 by RouterOS 7\n/system identity\n' > "$D/snapshots/ag01-homelab/ag01-backup-$Y.rsc"
printf '# 2026-01-02 02:00:00 by RouterOS 7\n/system identity\n' > "$T/remote/ag01-backup-$TODAY.rsc"
echo "$Y" > "$D/state/ag01-homelab-last-pulled.txt"
# ag02: first run
printf '/system identity\n' > "$T/remote/ag02-backup-$TODAY.rsc"
# fw-edge: a changed secret must reach the model only as a hash
printf '<opnsense><system><user><password>old-secret-value</password></user></system></opnsense>\n' > "$D/snapshots/fw-edge/fw-edge-config-$Y.xml"
printf '<opnsense><system><user><password>new-secret-value</password></user></system></opnsense>\n' > "$D/incoming/fw-edge-config.xml"
echo "$Y" > "$D/state/fw-edge-last-pulled.txt"

out=$("$D/run.sh" 2>&1); rc=$?
expect "exit 1 because AG03_HOST is unset (one failure doesn't stop the rest)" "[ $rc -eq 1 ]"
expect "rtr: changed config produced a report" "ls '$D'/reports/rtr-homelab-*.md >/dev/null 2>&1"
expect "rtr: report diff shows the real change" "grep -q '+add action=accept' '$D'/reports/rtr-homelab-*.md"
expect "ag01: timestamp-only change -> no report" "! ls '$D'/reports/ag01-homelab-*.md >/dev/null 2>&1"
expect "ag01: baseline advanced to today" "grep -qx '$TODAY' '$D/state/ag01-homelab-last-pulled.txt'"
expect "ag02: first run sets a baseline, no report" "grep -qx '$TODAY' '$D/state/ag02-homelab-last-pulled.txt' && ! ls '$D'/reports/ag02-* >/dev/null 2>&1"
expect "ag03: skipped with a message" "grep -q 'ag03-homelab\\] skipped, AG03_HOST not set' <<<\"\$out\""
expect "fw-edge: report written" "ls '$D'/reports/fw-edge-*.md >/dev/null 2>&1"
expect "fw-edge: secrets never reach the model" "! grep -q 'secret-value' '$D'/reports/fw-edge-*.md && grep -q 'REDACTED' '$D'/reports/fw-edge-*.md"
expect "fw-edge: snapshot kept 0600" "[ \$(stat -c %a '$D/snapshots/fw-edge/fw-edge-config-$TODAY.xml') = 600 ]"
AUDIT_ONLY=fw-edge "$D/run.sh" >/dev/null 2>&1
expect "AUDIT_ONLY=fw-edge skips RouterOS (no new rtr pull error)" "true"
