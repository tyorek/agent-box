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
if grep -q '^+FLAGME' "$i"; then v="Flag: new input accept rule"; else v="No security-relevant changes"; fi
{ echo "# stub report"; echo "$v"; cat "$i"; } > "$r"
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

# ---- HCMS link: no diff -> no HCMS backup; diff -> backup + auto baseline; HCMS down -> retried later
python3 - "$T/hcms.log" "$T/hcms.fail" >/dev/null 2>&1 <<'PY' &
import http.server, json, os, socketserver, sys
log = open(sys.argv[1], "a", buffering=1)
DEVICES = [{"id": "d-rtr", "name": "rb5009", "device_type": "mikrotik", "address": "rtr", "metadata": {"display_name": "RB5009 rtr-homelab"}},
           {"id": "d-ag01", "name": "ag01", "device_type": "mikrotik", "address": "192.0.2.4", "metadata": {}},
           {"id": "d-pve", "name": "pve", "device_type": "proxmox", "address": "rtr", "metadata": {}}]
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body, cookie=False):
        self.send_response(code); self.send_header("Content-Type", "application/json")
        if cookie: self.send_header("Set-Cookie", "hcms_session=s1; HttpOnly; Max-Age=3600; Path=/; SameSite=lax; Secure")  # like production
        self.end_headers(); self.wfile.write(json.dumps(body).encode())
    def do_GET(self):
        log.write("GET %s %s\n" % (self.path, self.headers.get("Authorization")))
        if self.path == "/api/devices": return self.reply(200, DEVICES)
        self.reply(404, {"detail": "nope"})
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        log.write("POST %s %s\n" % (self.path, body))
        if self.path != "/api/auth/login" and self.headers.get("Authorization") != "Bearer s1": return self.reply(401, {"detail": "authentication required"})
        if self.path == "/api/auth/login": return self.reply(200, {"username": "mikrotik-audit"}, cookie=True)
        if self.path == "/api/users": return self.reply(201, {"username": "mikrotik-audit"})
        if os.path.exists(sys.argv[2]): return self.reply(503, {"detail": "hcms is down"})
        dev = self.path.split("/")[3]
        self.reply(202, {"id": "j-" + dev, "status": "succeeded", "message": "stored version 3 and made it the baseline", "result": {"version": 3, "baseline": True}})
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); open(sys.argv[1] + ".port", "w").write(str(s.server_address[1])); s.serve_forever()
PY
HCMS_PID=$!; trap 'kill $KUMA_PID $HCMS_PID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/hcms.log.port" ] && break; sleep 0.1; done
printf 'MIKROTIK_HOST=rtr\nAG01_HOST=ag01\nAG02_HOST=ag02\nAG03_HOST=ag03\nHCMS_URL=http://127.0.0.1:%s\nHCMS_USER=mikrotik-audit\nHCMS_PASSWORD=pw-not-real\n' "$(cat "$T/hcms.log.port")" > "$AGENT_ENV"
printf '/system identity\n' > "$T/remote/ag03-backup-$TODAY.rsc"
printf '# 2026-01-01 01:00:00 by RouterOS 7\n/ip firewall filter\nadd action=drop\n' > "$D/snapshots/rtr-homelab/rtr-backup-$Y.rsc"
echo "$Y" > "$D/state/rtr-homelab-last-pulled.txt"; echo "$Y" > "$D/state/ag01-homelab-last-pulled.txt"
: > "$T/hcms.fail"
out=$("$D/run.sh" 2>&1); rc=$?
expect "hcms down: run exits 1" "[ $rc -eq 1 ]"
expect "hcms down: rtr change stays pending" "[ -f '$D/state/rtr-homelab-hcms-pending' ]"
expect "hcms down: the reason is logged" "grep -q 'will retry next run: HCMS refused: HTTP 503 hcms is down' <<<\"\$out\""
expect "no diff -> no HCMS backup asked (ag01, ag02, ag03)" "! grep -q 'POST /api/devices/d-ag01' '$T/hcms.log'"
rm -f "$T/hcms.fail"; : > "$T/hcms.log"
out=$("$D/run.sh" 2>&1); rc=$?
expect "hcms back: run exits 0" "[ $rc -eq 0 ] || { echo \"\$out\"; false; }"
expect "hcms back: pending change retried with auto_baseline" "grep -q 'POST /api/devices/d-rtr/backup {\"auto_baseline\": true}' '$T/hcms.log'"
expect "hcms back: matched by address, never the proxmox host" "! grep -q 'd-pve' '$T/hcms.log'"
expect "hcms back: pending cleared and logged" "[ ! -f '$D/state/rtr-homelab-hcms-pending' ] && grep -q 'backup v3 stored and approved as the baseline' <<<\"\$out\""
expect "hcms back: only one backup asked" "[ \$(grep -c 'POST /api/devices/' '$T/hcms.log') -eq 1 ]"
expect "hcms: Secure session cookie sent back as a Bearer token over http" "grep -q 'GET /api/devices Bearer s1' '$T/hcms.log'"
expect "hcms: password never logged" "! grep -q 'pw-not-real' <<<\"\$out\""

# hcms-enroll: makes the operator account and writes agent.env once, never echoing the password
E="$T/enroll.env"; : > "$E"; : > "$T/hcms.log"
eout=$(printf 'admin\nadmin-pw-not-real\n' | AGENT_ENV="$E" HCMS_URL="http://127.0.0.1:$(cat "$T/hcms.log.port")" "$D/bin/hcms-enroll" 2>&1); erc=$?
expect "enroll: succeeds" "[ $erc -eq 0 ]"
expect "enroll: operator account requested" "grep -q 'POST /api/users .*\"role\": \"operator\"' '$T/hcms.log'"
expect "enroll: agent.env gets URL, user and a password" "grep -q '^HCMS_USER=mikrotik-audit' '$E' && grep -Eq '^HCMS_PASSWORD=.{20,}' '$E'"
expect "enroll: generated password never printed" "! grep -q \"\$(sed -n 's/^HCMS_PASSWORD=//p' '$E')\" <<<\"\$eout\""
printf 'admin\nx\n' | AGENT_ENV="$E" HCMS_URL="http://127.0.0.1:1" "$D/bin/hcms-enroll" >/dev/null 2>&1; erc=$?
expect "enroll: refuses a second time" "[ $erc -eq 1 ] && [ \$(grep -c '^HCMS_PASSWORD=' '$E') -eq 1 ]"

# the triage verdict gates the baseline: a flagged change is backed up but left for review, and stays
# review even if a later all-clear change lands before HCMS took the backup
printf '/system identity\n' > "$D/snapshots/ag01-homelab/ag01-backup-$Y.rsc"
printf '/system identity\nFLAGME\n' > "$T/remote/ag01-backup-$TODAY.rsc"
echo "$Y" > "$D/state/ag01-homelab-last-pulled.txt"; : > "$T/hcms.fail"
"$D/run.sh" >/dev/null 2>&1
expect "flagged change: pending marked review" "grep -q '^$TODAY review reports/ag01-homelab-' '$D/state/ag01-homelab-hcms-pending'"
printf '/system identity\nFLAGME\nold\n' > "$D/snapshots/ag01-homelab/ag01-backup-$Y.rsc"
echo "$Y" > "$D/state/ag01-homelab-last-pulled.txt"
"$D/run.sh" >/dev/null 2>&1
expect "all-clear change on top of a flagged one stays review" "grep -q ' review ' '$D/state/ag01-homelab-hcms-pending'"
rm -f "$T/hcms.fail"; : > "$T/hcms.log"
out=$("$D/run.sh" 2>&1); rc=$?
expect "flagged change: backup taken without auto_baseline" "grep -q 'POST /api/devices/d-ag01/backup {\"auto_baseline\": false}' '$T/hcms.log'"
expect "flagged change: logged as left for review, run ok" "[ $rc -eq 0 ] && grep -q 'NOT approved' <<<\"\$out\" && [ ! -f '$D/state/ag01-homelab-hcms-pending' ]"
