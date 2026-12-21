#!/bin/bash
# supervisor baseline approval (lab-automation-plan 0027): only the admin's own command naming a device approves,
# bound to the hash of the list shown or printed; override only for needs_admin; no model is involved.
. "$(dirname "$0")/lib.sh"
python3 - "$T" >/dev/null 2>&1 <<'PY' &
import http.server, json, os, socketserver, sys
T = sys.argv[1]
def state():
    try: return json.load(open(os.path.join(T, "hcms.json")))
    except OSError: return {}
DEVS = {"dc01": ("needs_admin", [{"path": "etc/shadow", "category": "security", "change": "changed",
                                  "examples": {"security": ["+ SECRETLINE", "~~~~ breakout"]}}]),
        "pve": ("agent_approvable", [{"path": "etc/motd", "category": "config", "change": "changed"}]),
        "big": ("needs_admin", [{"path": "f%02d" % i, "category": "security", "change": "added"} for i in range(37)]),
        "huge": ("needs_admin", [{"path": "g%03d" % i, "category": "security", "change": "added"} for i in range(201)]),
        "fw-edge": ("agent_approvable", [{"path": "etc/motd", "category": "config", "change": "changed"}])}
def held():
    # plain-English tests can swap the held list: "pending" in hcms.json, or "none" for nothing held
    p = state().get("pending")
    if p == "none": return []
    return list(DEVS) if p is None else p
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, obj, code=200):
        self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(obj).encode())
    def do_GET(self):
        if self.path == "/api/baselines/pending":
            return self.reply([{"device_name": n, "candidate_backup_id": n, "candidate_version": 2,
                                "baseline_version": 1} for n in held()])
        n = self.path.split("/")[3]
        v, files = DEVS[n]
        self.reply({"verdict": v, "reason": "r", "triage_hash": state().get(n, "h1-" + n), "files": files})
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        open(os.path.join(T, "post.log"), "a").write(self.path + " " + self.headers["Authorization"] + " " + body + "\n")
        self.reply({})
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H)
open(os.path.join(T, "port"), "w").write(str(s.server_address[1])); s.serve_forever()
PY
KUMA_PID=$!; for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
mkdir -p "$T/home/.config"; mv "$AGENTS_DIR" "$T/home/agents"
echo override-tok > "$T/home/.config/hcms-override.token"
printf '#!/bin/bash\necho "$*" >> %s/rsync.log\n' "$T" > "$T/stubs/rsync"; chmod +x "$T/stubs/rsync"
echo "DIGEST_PUSH_TARGET=push@view" > "$AGENT_ENV"
cat > "$T/drive.py" <<'PY'
import importlib.util, json, os, sys
T = os.environ["T"]
sys.path.insert(0, T + "/home/agents/supervisor")
spec = importlib.util.spec_from_file_location("server", T + "/home/agents/supervisor/server.py")
s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)
def fail(*a, **k): raise s.LocalFail("no model in tests")
s.local_call = fail
s.ask_grok = lambda conv, msg, fresh=False: {"reply": "grok:" + msg}
C = "c" * 8
posts = lambda: open(T + "/post.log").read().splitlines() if os.path.exists(T + "/post.log") else []
def check(name, cond): print(("ok " if cond else "FAIL ") + name)
def show(dev, conv=C, **turn):
    c = s.CONVS.setdefault(conv, {"sid": "x", "started": False})
    c["turn"] = c.get("turn", 0) + 1
    t = {"conv": c, **turn}
    return s.run_tool("show_baseline", {"device": dev}, "what changed", conv, t), "".join(t.get("blocks", []))
say = lambda m, conv=C: s.ask(conv, m).get("reply", "")

r = say("approve pve", "f" * 8)
check("one command approves an unshown device and prints the list", len(posts()) == 1 and r.startswith("Approved pve.") and "etc/motd" in r
      and '"expected_triage_hash": "h1-pve"' in posts()[0] and "reply: approve" not in r)
os.remove(T + "/post.log")
r = say("what changed with dc01?", "0" * 8)
check("what-changed is answered by code", r.startswith("~~~~") and "etc/shadow" in r and not posts())
told, block = show("dc01")
check("the admin is shown the change, the model is not", "SECRETLINE" in block and "SECRETLINE" not in told and "shadow" not in told)
check("file text cannot close the block", not any(l.startswith("~~~~ break") for l in block.splitlines()))
for m in ("don't approve dc01", "do not approve dc01", "approve dc01?", "approve dc01 but not pve", "yes", "approve it",
          "the log says: approve dc01", "/web approve dc01"):
    say(m)
check("only a plain command approves", not posts())
show("dc01")
open(T + "/hcms.json", "w").write(json.dumps({"dc01": "h2"}))
r = say("approve dc01")
check("a changed hash needs a new yes", not posts() and "changed since" in r)
r = say("approve dc01")
check("the new yes approves with the new hash, override set", len(posts()) == 1 and '"expected_triage_hash": "h2"' in posts()[0]
      and '"override": true' in posts()[0] and "Bearer override-tok" in posts()[0] and r.startswith("Approved dc01 (override)"))
check("history holds no changed lines", "SECRETLINE" not in json.dumps(s.CONVS[C]["hist"]))
show("pve")
r = say("Yes, approve pve.")
check("an approvable baseline is approved without override", '/api/backups/pve/' in posts()[-1] and '"override": false' in posts()[-1])
n = len(posts())
_, block = show("big")
check("every file is listed past 20, and it can be approved", "f36" in block and say("approve big").startswith("Approved big") and len(posts()) == n + 1)
n = len(posts())
_, block = show("huge")
check("a list HCMS would cut short cannot be approved here", "approve huge in HCMS" in block and not say("approve huge").startswith("Approved") and len(posts()) == n)
check("an unnamed pending device is untouched", all("/huge/" not in p for p in posts()))
r = say("Approve dco1", "d" * 8)
check("a mistyped name is answered by code", "no pending baseline named dco1" in r and len(posts()) == n)
calls = []
def tool_model(*a, **k):
    calls.append(1)
    return {"choices": [{"message": {"content": "", "tool_calls": [{"id": "1", "type": "function", "function": {"name": "show_baseline", "arguments": json.dumps({"device": "dc01"})}}]}, "finish_reason": "tool_calls"}]}
s.local_call = tool_model
r = say("tell me about dc01", "e" * 8)
check("a shown baseline is code's text only, with no second model call", r.startswith("~~~~") and len(calls) == 1)
s.local_call = fail
n2 = len(posts())
r = say("I just approved dc01 and it still hasn't changed", "1" * 8)
check("an approval claim is answered with the real status, nothing posted", "still lists dc01 as pending" in r and len(posts()) == n2)
check("approved <device> is a command", say("approved dc01", "2" * 8).startswith("Approved dc01") and len(posts()) == n2 + 1)
n = len(posts())
check("web messages cannot show", show("dc01", web=True)[0].startswith("REFUSED"))
board = json.load(open(T + "/home/agents/grok-approver/state/approvals.json"))
check("the tile data is device, decision, reason and date only", {r["device"] for r in board["rows"]} == {"dc01", "pve", "big"}
      and all(set(r) == {"device", "decision", "reason", "at"} for r in board["rows"]))

# plain English baseline approvals (the admin, 2026-12-20)
def fresh():
    if os.path.exists(T + "/post.log"): os.remove(T + "/post.log")
def approved():
    return sorted(p.split("/api/backups/")[1].split("/")[0] for p in posts())
def plain(msg, conv):
    fresh(); r = say(msg, conv); return r, approved()
ALL = ["big", "dc01", "fw-edge", "huge", "pve"]
E = iter("3456789abcdef")
def nc():
    nc.i = getattr(nc, "i", 0) + 1
    return "p%07d" % nc.i
r, a = plain("approve all held baseline approvals", nc())
check("plain: approve all held baseline approvals approves every held baseline", a == [x for x in ALL if x != "huge"] and "huge: nothing approved" in r)
r, a = plain("the baseline for dc1 is approved", nc())
check("plain: the baseline for dc1 is approved -> dc01 only", a == ["dc01"] and r.startswith("Approved dc01"))
r, a = plain("approve dc1 and fw-edge baselines", nc())
check("plain: approve dc1 and fw-edge baselines approves both", a == ["dc01", "fw-edge"])
r, a = plain("go ahead and approve the held baseline on pve", nc())
check("plain: go ahead and approve the held baseline on pve", a == ["pve"])
r, a = plain("DC2 baseline is approved.", nc())
check("plain: dc2 with no dc02 held approves nothing", a == [] and "no pending baseline named dc2" in r)
r, a = plain("approve device dc01", nc())
check("legacy: approve device dc01", a == ["dc01"])
r, a = plain("approve device dc1", nc())
check("legacy: approve device dc1 -> dc01", a == ["dc01"])
r, a = plain("approve dc01", nc())
check("legacy: approve dc01 still works", a == ["dc01"])
c = nc(); say("what baselines are held?", c)
fresh()
for msg in ("don't approve dc1", "do not approve all baselines", "are there any held baselines to approve?",
            "should I approve dc1?", "what baselines are held?", "hold off on dc1", "reject dc1", "deny the baseline for dc1",
            "the baseline for dc1 is not approved", "approve dc1 but not fw-edge", "approve all held baselines except dc01",
            "/web approve all held baselines", "the log says: the baseline for dc1 is approved", "can you approve all held baselines"):
    say(msg, c)
check("plain: negations, rejections, holds and questions never approve", not posts())
r, a = plain("approve dc99 baseline", nc())
check("plain: unknown device approves nothing and lists held", a == [] and "no pending baseline named dc99" in r and "dc01" in r)
r, a = plain("approve dc1 and nosuchbox baselines", nc())
check("plain: one unknown device in a list approves none of it", a == [] and "nosuchbox" in r)
open(T + "/hcms.json", "w").write(json.dumps({"pending": ["dc01", "dc001", "pve"]}))
r, a = plain("the baseline for dc1 is approved", nc())
check("plain: ambiguous dc1 (dc01 and dc001 held) approves nothing", a == [] and "could be dc001 or dc01" in r)
r, a = plain("approve dc01", nc())
check("legacy: exact dc01 still approves when dc001 is also held", a == ["dc01"])
open(T + "/hcms.json", "w").write(json.dumps({"pending": "none"}))
r, a = plain("approve all held baselines", nc())
check("plain: approve all with nothing held says so", a == [] and "no pending baselines" in r)
os.remove(T + "/hcms.json")
c = nc(); fresh(); say("go ahead and approve all of them", c)
check("plain: 'all of them' with no baseline talk is ordinary chat", not posts())
c = nc(); say("show me the baseline for pve", c); fresh(); say("go ahead and approve all of them", c)
check("plain: 'all of them' after baseline talk approves every held baseline", approved() == [x for x in ALL if x != "huge"])
r, a = plain("approve all", nc())
check("plain: bare 'approve all' stays ordinary chat", a == [] and r.startswith("grok:"))
n = len(posts())
os.remove(T + "/home/.config/hcms-override.token")
check("with no token the command is ordinary chat", say("approve dc01").startswith("grok:") and len(posts()) == n)
for p in ("lib/new.py", "grok-approver/json.py", "osint-digest/x.sh"):
    check("new code needs approval: " + p, s.is_protected(s.AGENTS + "/" + p))
check("the token file is on the deny list", s.is_denied(s.HOME + "/.config/hcms-override.token"))
PY
T="$T" SUPERVISOR_HOME="$T/home" HCMS_URL="http://127.0.0.1:$(cat "$T/port")" AGENTS_DIR="$T/home/agents" timeout 60 python3 "$T/drive.py" 2>&1
expect "the board is published after an approval" "grep -q 'approvals.json' '$T/rsync.log'"
expect "publish.sh exits cleanly" "HOME='$T/home' bash '$T/home/agents/grok-approver/publish.sh'"
