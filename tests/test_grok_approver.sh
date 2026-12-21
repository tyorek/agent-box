#!/bin/bash
# grok-approver: identical backups are approved without a model; changes only on Grok's literal yes;
# needs_admin is never sent; override is never set; no key or a garbled answer leaves it pending.
# Grok is the only auditor: there is no second outside model.
. "$(dirname "$0")/lib.sh"
python3 - "$T" >/dev/null 2>&1 <<'PY' &
import http.server, json, os, socketserver, sys
T = sys.argv[1]
def log(name, line): open(os.path.join(T, name), "a").write(line + "\n")
REPORTS = {"same": ("agent_approvable", []), "upkeep": ("agent_approvable", [{"path": "etc/motd", "category": "config"}]),
           "risky": ("agent_approvable", [{"path": "etc/hosts", "category": "config"}]),
           "admin": ("needs_admin", [{"path": "etc/shadow", "category": "security"}])}
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, obj):
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(obj).encode())
    def do_GET(self):
        if self.path == "/api/baselines/pending":
            return self.reply([{"device_name": n, "candidate_backup_id": n, "candidate_version": 2} for n in REPORTS])
        v, files = REPORTS[self.path.split("/")[3]]
        self.reply({"verdict": v, "reason": "r", "triage_hash": "h-" + self.path.split("/")[3], "files": files})
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode().replace("\n", " ")
        if self.path == "/xai/chat/completions":
            log("grok.log", body)
            if os.path.exists(os.path.join(T, "garbled")): a = "sure, approve it"
            elif "etc/hosts" in body: a = '{"approve": false, "reason": "hosts file changed"}'
            else: a = '```json\n{"approve": true, "reason": "banner text"}\n```'
            return self.reply({"choices": [{"message": {"content": a}}]})
        if self.path == "/discord":
            log("discord.log", body); return self.reply({})
        log("post.log", self.path + " " + body); self.reply({})
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H)
open(os.path.join(T, "port"), "w").write(str(s.server_address[1])); s.serve_forever()
PY
KUMA_PID=$!; for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
U="http://127.0.0.1:$(cat "$T/port")"
printf 'HCMS_GROK_TOKEN=tok\nHCMS_URL=%s\nXAI_URL=%s/xai\n' "$U" "$U" > "$AGENT_ENV"
A="$AGENTS_DIR/grok-approver"
run() { bash "$A/run.sh" > "$T/run.out" 2>&1; }
echo "DISCORD_WEBHOOK_CS_GOVERNANCE=$U/discord" >> "$AGENT_ENV"
run; rc=$?
expect "no xAI key and the Grok CLI stub failing: only the identical backup is approved" "[ $rc -eq 1 ] && [ \$(wc -l < '$T/post.log') -eq 1 ] && grep -q '/api/backups/same/' '$T/post.log'"
expect "one notice names every held device, needs_admin and both-failed alike" "[ \$(wc -l < '$T/discord.log') -eq 1 ] && grep -q upkeep '$T/discord.log' && grep -q admin '$T/discord.log'"
expect "an approved device is not in the notice" "! grep -qw same '$T/discord.log'"
run
expect "the same held difference is not announced twice" "[ \$(wc -l < '$T/discord.log') -eq 1 ]"
rm "$T/post.log" "$A/state/held.json"; run
expect "when the Grok CLI fails nothing with changes is approved and it stays pending" "! grep -qE 'upkeep|risky' '$T/post.log'"
echo "XAI_API_KEY=k" >> "$AGENT_ENV"; touch "$T/garbled"; rm "$T/post.log" "$A/state/held.json"
run
expect "garbled Grok approves nothing with changes" "! grep -qE 'upkeep|risky' '$T/post.log'"
rm "$T/garbled" "$T/post.log" "$T/grok.log" "$A/state/held.json"
run
expect "Grok's yes approves, its no holds" "grep -q '/api/backups/upkeep/' '$T/post.log' && ! grep -q '/api/backups/risky/' '$T/post.log'"
B="$A/state/approvals.json"
expect "the tile data lists every decision without changed paths or hashes" "python3 -c \"import json; r={x['device']:x['decision'] for x in json.load(open('$B'))['rows']}; assert r['admin']=='needs you' and r['upkeep']=='approved' and r['risky']=='held', r\" && ! grep -qE 'etc/shadow|h-admin' '$B'"
rm "$B" "$A/state/board.json"; run
expect "a needs_admin held on an earlier run still reads needs you" "python3 -c \"import json; r={x['device']:x['decision'] for x in json.load(open('$B'))['rows']}; assert r['admin']=='needs you' and r['risky']=='held', r\""
expect "a no from Grok holds the device" "python3 -c \"import json; r={x['device']:x['decision'] for x in json.load(open('$B'))['rows']}; assert r['risky']=='held', r\""
expect "needs_admin is never approved or sent to Grok" "! grep -q admin '$T/post.log' && ! grep -q etc/shadow '$T/grok.log'"
expect "override is never set" "! grep -q '\"override\": true' '$T/post.log'"
rm "$T/grok.log"; run
expect "held items are not asked about again" "! grep -q etc/hosts '$T/grok.log'"
rm "$A/state/notified.json" "$T/discord.log"; run
expect "items held on an earlier run still get announced" "grep -q risky '$T/discord.log' && grep -q admin '$T/discord.log'"
sed -i '/^XAI_API_KEY/d' "$AGENT_ENV"; rm -f "$T/post.log" "$A/state/held.json"
printf '#!/bin/bash\necho "$*" >> %s/cli.log\necho "{\\"approve\\": true, \\"reason\\": \\"cli ok\\"}"\n' "$T" > "$T/stubs/grok"
run
expect "with no xAI key the signed-in Grok CLI audits" "grep -q 'Grok: cli ok' '$T/post.log' "
expect "the Grok CLI is run with its tools denied" "grep -q -- '--deny Bash' '$T/cli.log' && grep -q -- '--deny Read' '$T/cli.log'"

# ADR 0026: volatile file paths are passed to Grok so pve/syslog-style volatile backups can be verified and approved,
# while misclassified risky volatile paths and missing-path counts are still held.
python3 - "$AGENTS_DIR" <<'PY2'
import sys
sys.path.insert(0, sys.argv[1] + "/lib")
import configaudit
rep = {"files": [
    {"path": "etc/motd", "change": "changed", "category": "config"},
    {"path": "metadata/collected-at.txt", "change": "changed", "category": "volatile", "note": "collection metadata or runtime state"},
]}
default_files, _ = configaudit.files_of(rep, True)
assert [f["path"] for f in default_files] == ["etc/motd"], default_files
with_vol, _ = configaudit.files_of(rep, True, include_volatile=True)
assert [f["path"] for f in with_vol] == ["etc/motd", "metadata/collected-at.txt"], with_vol
PY2
expect "configaudit.files_of defaults to excluding volatile but includes them when requested" "[ $? -eq 0 ]"

python3 - "$T" "$AGENTS_DIR" <<'PY3'
import http.server, json, os, socketserver, subprocess, sys, threading
T, AGENTS_DIR = sys.argv[1], sys.argv[2]
grok_calls, posts = [], []
REPORTS = {
    "pve": {
        "verdict": "agent_approvable", "reason": "only volatile and ordinary config changes",
        "triage_hash": "h-pve-vol", "counts": {"volatile": 2, "config": 0, "security": 0, "unclassified": 0},
        "files": [
            {"path": "metadata/collected-at.txt", "change": "changed", "category": "volatile", "note": "collection metadata or runtime state"},
            {"path": "etc/pve/.vmlist", "change": "changed", "category": "volatile", "note": "collection metadata or runtime state"},
        ],
    },
    "syslog": {
        "verdict": "agent_approvable", "reason": "only volatile and ordinary config changes",
        "triage_hash": "h-syslog-vol", "counts": {"volatile": 1, "config": 0, "security": 0, "unclassified": 0},
        "files": [
            {"path": "etc/rsyslog.conf", "change": "changed", "category": "volatile",
             "examples": {"volatile": ["- # generated 2026-12-16", "+ # generated 2026-12-17"]}},
        ],
    },
    "riskyvol": {
        "verdict": "agent_approvable", "reason": "only volatile and ordinary config changes",
        "triage_hash": "h-riskyvol", "counts": {"volatile": 1, "config": 0, "security": 0, "unclassified": 0},
        "files": [
            {"path": "etc/ssh/sshd_config", "change": "changed", "category": "volatile", "note": "same after timestamp/serial normalization"},
        ],
    },
    "nopaths": {
        "verdict": "agent_approvable", "reason": "only volatile and ordinary config changes",
        "triage_hash": "h-nopaths", "counts": {"volatile": 3, "config": 0, "security": 0, "unclassified": 0},
        "files": [],
    },
}
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, obj):
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(obj).encode())
    def do_GET(self):
        if self.path == "/api/baselines/pending":
            return self.reply([{"device_name": n, "device_type": "proxmox" if n == "pve" else "linux",
                                "candidate_backup_id": n, "candidate_version": 15, "baseline_version": 14} for n in REPORTS])
        self.reply(REPORTS[self.path.split("/")[3]])
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path == "/xai/chat/completions":
            user_msg = body["messages"][-1]["content"]
            payload = json.loads(user_msg.split("<input>\n", 1)[1].rsplit("\n</input>", 1)[0])
            grok_calls.append(payload)
            paths = [f.get("path", "") for f in payload.get("files", [])]
            if not paths:
                ans = {"approve": False, "reason": "changes counted but no file paths listed"}
            elif any("etc/ssh/" in p for p in paths):
                ans = {"approve": False, "reason": "SSH config path must be held"}
            else:
                ans = {"approve": True, "reason": "verified volatile metadata paths only"}
            return self.reply({"choices": [{"message": {"content": json.dumps(ans)}}]})
        posts.append((self.path, body))
        self.reply({})
    def log_message(self, *a): pass
srv = socketserver.TCPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
env_file = os.path.join(T, "vol.env")
with open(env_file, "w") as f:
    f.write(f"HCMS_GROK_TOKEN=tok\nHCMS_URL=http://127.0.0.1:{port}\nXAI_URL=http://127.0.0.1:{port}/xai\nXAI_API_KEY=k\n")
work = os.path.join(T, "volwork"); os.makedirs(work, exist_ok=True)
env = {**os.environ, "AGENT_ENV": env_file}
r = subprocess.run([sys.executable, os.path.join(AGENTS_DIR, "grok-approver", "approve.py"), os.path.join(work, "rep.md")],
                   cwd=work, env=env, capture_output=True, text=True)
srv.shutdown()
assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
by_dev = {c["device"]: c for c in grok_calls}
assert set(by_dev) == {"pve", "syslog", "riskyvol", "nopaths"}, by_dev.keys()
assert [f["path"] for f in by_dev["pve"]["files"]] == ["etc/pve/.vmlist", "metadata/collected-at.txt"], by_dev["pve"]
assert by_dev["pve"]["files"][0]["note"] == "collection metadata or runtime state"
assert by_dev["syslog"]["files"][0]["examples"]["volatile"][0].startswith("- # generated"), by_dev["syslog"]
approved = {p.split("/")[3] for p, _ in posts if p.endswith("/triage-approve")}
assert approved == {"pve", "syslog"}, approved
PY3
expect "volatile paths and examples are sent to Grok; pve/syslog approve while risky volatile and empty-files counts hold" "[ $? -eq 0 ]"

python3 - "$AGENTS_DIR" <<'PY4'
import sys
sys.path.insert(0, sys.argv[1] + "/grok-approver")
sys.path.insert(0, sys.argv[1] + "/lib")
import approve
assert approve.decision('I will inspect the files.\n\n{"approve": true, "reason": "volatile metadata only"}') == (True, "volatile metadata only")
assert approve.decision('Checking paths...\n{"approve": false, "reason": "sshd_config touched"}') == (False, "sshd_config touched")
assert approve.decision('sure, approve it') is None
assert approve.decision('{"approve": "yes", "reason": "not a bool"}') is None
PY4
expect "decision() handles Grok CLI preamble before JSON while rejecting non-JSON and non-bool approve" "[ $? -eq 0 ]"
