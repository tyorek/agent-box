#!/bin/bash
# daily-digest --collect-only with nothing reachable: every collector must degrade to ERROR lines,
# and the agents section must follow agents.json.
. "$(dirname "$0")/lib.sh"
for c in curl ssh dig; do printf '#!/bin/bash\nexit 7\n' > "$T/stubs/$c"; chmod +x "$T/stubs/$c"; done
mkdir -p "$AGENTS_DIR/wazuh-triage/logs" "$AGENTS_DIR/wazuh-triage/reports" "$AGENTS_DIR/attack-stories/logs"
echo "last wazuh log line" > "$AGENTS_DIR/wazuh-triage/logs/cron.log"
echo "# triage report" > "$AGENTS_DIR/wazuh-triage/reports/2026-11-29T0000Z.md"
echo '{"id":"S1","severity":"high","events":3,"tactics":["TA0001"],"entities":["10.0.0.1"]}' > "$AGENTS_DIR/attack-stories/stories.jsonl"
out=$(timeout 60 "$AGENTS_DIR/daily-digest/run.sh" --collect-only 2>&1); rc=$?
expect "collect-only exits 0 with nothing reachable" "[ $rc -eq 0 ]"
expect "Proxmox failure is an ERROR line, not a crash" "grep -q 'ERROR: Proxmox API request failed' <<<\"\$out\""
expect "agents section lists the registry's digest agents" "grep -q '^### wazuh-triage' <<<\"\$out\" && grep -q '^### mikrotik-audit' <<<\"\$out\""
expect "agents without a digest entry are left out" "! grep -q '^### osint-digest' <<<\"\$out\""
expect "wazuh-triage log tail and report included" "grep -q 'last wazuh log line' <<<\"\$out\" && grep -q 'triage report' <<<\"\$out\""
expect "attack-stories uses its own collector" "grep -q 'S1 high 3 TA0001 10.0.0.1' <<<\"\$out\""
expect "NAS and Unbound collectors still run" "grep -q '^## NAS' <<<\"\$out\" && grep -q '^## Unbound' <<<\"\$out\""
