#!/usr/bin/env python3
"""baselines -- approve the HCMS baselines the admin names in the supervisor chat (lab-automation-plan 0027).

The override token lives in ~/.config/hcms-override.token (outside agent.env, so the Grok fallback,
Grok and the agents never get it in their environment, and on the chat's deny list). Only this module
reads it. No model approves anything: a model may ask for a baseline to be shown, the block the admin reads
is printed by this code, and the approval happens only when his own message is an approval command
naming that device. It is bound to the triage hash he was shown, or, if he was not shown it in this
chat, to the hash of the list printed with the result.
"""
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

import approvalboard
import configaudit

SHOWN_MINUTES = 30
MAX_SHOWN = 200                    # HCMS itself lists no more than this
# "I already approved hcms": not a command, but the status is a fact code knows and the model guessed at.
CLAIM = re.compile(r"^\s*(?:i|i've|i\u2019ve|ive)\b[^?]*\b(?:approved|accepted)\b", re.I)
PRONOUNS = {"it", "that", "this", "them", "these", "those", "all", "everything"}
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
LIST = rf"{NAME}(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+|\s*&\s*){NAME})*?"
# "what changed with aptcache" is answered by code: the model read other files and answered about the wrong box.
ASK = re.compile(rf"^\s*(?:what(?:'s|\s+has)?\s+changed|show\s+(?:me\s+)?(?:the\s+)?(?:changes|baseline))\s+(?:on|with|in|for)\s+"
                 rf"(?P<n>{NAME}?)\s*[?.!]*\s*$", re.I)
# The whole message must be the command: anything else ("don't ...", "... but not pve", a question) is chat.
COMMAND = re.compile(
    rf"^\s*(?:yes[,.]?\s+)?(?:please\s+)?(?:(?:approved?|accept(?:ed)?)\s+(?:the\s+)?(?:baselines?\s+(?:for\s+|on\s+)?)?"
    rf"(?P<a>{LIST})(?:(?:'s)?\s+baselines?)?|(?P<b>{LIST})\s+(?:is|are)\s+approved)(?:\s+please)?\s*[.!]*\s*$", re.I)


class Baselines:
    def __init__(self, agents_dir, token_file, base_url, log):
        self.agents, self.token_file, self.base, self.log = agents_dir, token_file, base_url.rstrip("/"), log

    def enabled(self):
        return os.path.isfile(self.token_file)

    def _token(self):
        with open(self.token_file) as f:
            return f.read().strip()

    def _pending(self):
        return {d["device_name"].lower(): d for d in configaudit.get(self.base, self._token(), "/api/baselines/pending")}

    def _triage(self, bid):
        return configaudit.get(self.base, self._token(), f"/api/backups/{bid}/triage")

    def show(self, device, conv):
        """(what the model is told, the block the admin reads or None). conv is the conversation's dict."""
        if not self.enabled():
            return "Baseline approval is not set up: there is no override token on this box.", None
        try:
            pending = self._pending()
            dev = pending.get(str(device or "").strip().lower())
            if not dev:
                names = ", ".join(sorted(d["device_name"] for d in pending.values())) or "none"
                return f"Pending baselines: {names}.", None
            report = self._triage(dev["candidate_backup_id"])
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            return f"Cannot read HCMS: {e}", None
        name = dev["device_name"]
        # Every non-volatile file, worst first. Not configaudit.files_of: its 20-file limit is for model input.
        rows = sorted((f for f in report.get("files") or [] if f.get("category") != "volatile"),
                      key=lambda f: (configaudit.ORDER.get(f.get("category"), 1), f.get("path", "")))
        files = rows[:MAX_SHOWN]
        counted = sum(v for k, v in (report.get("counts") or {}).items() if k != "volatile")
        more = max(len(rows), counted) - len(files)
        out = [f"{name}: v{dev.get('candidate_version')} against baseline v{dev.get('baseline_version')}",
               f"HCMS verdict: {report.get('verdict')} ({report.get('reason')})"]
        for f in files:
            out.append(f"* {f.get('category')}: {f.get('path')} ({f.get('change')})"
                       + (f" -- {f['note']}" if f.get("note") else ""))
            for kind, lines in (f.get("examples") or {}).items():
                out += [f"    {kind}: {str(line)[:configaudit.MAX_LINE]}" for line in lines]
        if not files:
            out.append("* nothing but volatile differences")
        if more:
            out.append(f"* and {more} more files not listed")
            ask = f"Too many files to show here, so approve {name} in HCMS."
            conv.setdefault("shown", {}).pop(name.lower(), None)
        else:
            conv.setdefault("shown", {})[name.lower()] = {
                "name": name, "bid": dev["candidate_backup_id"], "hash": report.get("triage_hash") or "",
                "verdict": report.get("verdict"), "turn": conv.get("turn", 0), "at": time.time()}
            ask = f"To approve this, reply: approve {name}"
        block = "\n".join(l.replace("\r", " ").replace("\n", " ") for l in out)
        summary = (f"{name} is shown to the admin under your reply ({report.get('verdict')}: {report.get('reason')}). "
                   "Do not repeat or guess its contents, and you cannot approve it.")
        return summary, f"~~~~\n{block}\n~~~~\n{ask}"

    def command(self, message, conv):
        """None if the message is not an approval command. Otherwise (reply, short text for history)."""
        asked = ASK.match(message or "")
        if asked and self.enabled():
            told, block = self.show(asked.group("n"), conv)
            return (block, "(baseline shown)") if block else None     # not a pending device: ordinary chat
        m = COMMAND.match(message or "")
        if not m and self.enabled() and CLAIM.match(message or ""):
            try:
                pending = self._pending()
            except (urllib.error.URLError, OSError, ValueError, KeyError):
                return None
            named = [d["device_name"] for k, d in pending.items()
                     if re.search(rf"(?<![\w.-]){re.escape(k)}(?![\w-])", message, re.I)]
            if not named:
                return None
            text = (f"HCMS still lists {', '.join(named)} as pending, so that approval did not go through. "
                    f"Send: approve {' and '.join(named)}")
            return text, text
        if not m or not self.enabled():
            return None
        names = [n.rstrip(".") for n in re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+|\s*&\s*", m.group("a") or m.group("b"))]
        shown = conv.setdefault("shown", {})
        try:
            pending = self._pending()
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            text = f"Nothing approved: cannot read HCMS ({e})."
            return text, text
        if not any(n.lower() in pending or n.lower() in shown for n in names):
            if any(n.lower() in PRONOUNS for n in names):
                return None                 # "approve it", "approve that": ordinary chat
            waiting = ", ".join(sorted(d["device_name"] for d in pending.values())) or "none"
            text = f"Nothing approved: no pending baseline named {', '.join(names)}. Pending: {waiting}."
            return text, text
        replies, short, done = [], [], {}
        for n in names:
            text, block = self._approve(n, message, conv, pending)
            replies.append(text + (f"\n\n{block}" if block else ""))
            short.append(text)
            if text.startswith("Approved "):
                done[pending[n.lower()]["device_name"]] = ("approved", "approved by the admin in the supervisor chat")
        if done:
            self._publish(done)
        return "\n\n".join(replies), " ".join(short)

    def _approve(self, typed, message, conv, pending):
        key = typed.lower()
        dev, rec = pending.get(key), conv["shown"].get(key)
        if not dev:
            conv["shown"].pop(key, None)
            return f"{typed}: nothing approved, HCMS lists no pending baseline for it.", None
        name = dev["device_name"]
        listing = None
        if rec and time.time() - rec["at"] > SHOWN_MINUTES * 60:
            rec = None
        if rec:
            try:
                now = self._triage(dev["candidate_backup_id"]).get("triage_hash") or ""
            except (urllib.error.URLError, OSError, ValueError) as e:
                return f"{name}: nothing approved, cannot read HCMS ({e}).", None
            if dev["candidate_backup_id"] != rec["bid"] or now != rec["hash"]:
                _, block = self.show(name, conv)
                return f"{name}: nothing approved, it changed since you were shown it. It needs a new yes.", block
        else:
            # Not shown here: one command still approves (the admin, 2026-12-14). Code reads the list now,
            # binds the approval to that hash and prints the list with the result.
            told, block = self.show(name, conv)
            rec = conv["shown"].get(key)
            if not rec:
                return f"{name}: nothing approved.", block or told
            listing = block.rsplit("\n", 1)[0]           # without the "reply: approve" line
        override = rec["verdict"] != "agent_approvable"
        reason = (f"the admin approved in the supervisor chat {time.strftime('%Y-%m-%d %H:%M %Z')}: "
                  f"{' '.join(message.split())}")[:900]
        conv["shown"].pop(key, None)         # one yes, one attempt
        try:
            self._post_approval(rec["bid"], rec["hash"], override, reason)
        except urllib.error.HTTPError as e:
            self.log(f"baseline {name}: HCMS refused the approval (HTTP {e.code})")
            return f"{name}: nothing approved, HCMS refused (HTTP {e.code}). Ask to see it again.", None
        except (urllib.error.URLError, OSError, ValueError) as e:
            self.log(f"baseline {name}: approval call failed ({e})")
            return f"{name}: the approval call failed ({e}). Check the baseline in HCMS.", None
        self.log(f"baseline {name} approved by the admin, override={override}, hash={rec['hash'][:12]}")
        return f"Approved {name}" + (" (override)." if override else "."), listing

    def _post_approval(self, bid, triage_hash, override, reason):
        """The one place that sends an approval: bound to triage_hash, so HCMS refuses it if the diff changed."""
        req = urllib.request.Request(
            f"{self.base}/api/backups/{bid}/baseline/triage-approve", method="POST",
            data=json.dumps({"reason": reason, "expected_triage_hash": triage_hash, "override": override}).encode(),
            headers={"Authorization": "Bearer " + self._token(), "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)

    # -- the HCMS /isaac button (lab-automation-plan 0035): the same code path, no chat, no model ------------

    def pending_for(self, device):
        """The pending-baseline row for a device name (any case), or None. Raises on an HCMS error."""
        return self._pending().get(str(device or "").strip().lower())

    def triage_of(self, backup_id):
        return self._triage(backup_id)

    def history_of(self, device_id, start):
        """HCMS's per-version verdicts for this device, newest first from `start` down to the approved baseline
        (lab-automation-plan 0037). Read-only. Raises on an HCMS error."""
        q = urllib.parse.urlencode({"start": start, "limit": 30})
        return configaudit.get(self.base, self._token(), f"/api/devices/{urllib.parse.quote(str(device_id), safe='')}/backup-history?{q}")

    def approve_scanned(self, backup_id, triage_hash, override, reason):
        """(True, "") when HCMS approved; (False, why) otherwise. Never raises; callers have already judged the backup."""
        if not self.enabled():
            return False, "no override token on this box"
        try:
            self._post_approval(backup_id, triage_hash, override, reason[:900])
        except urllib.error.HTTPError as e:
            self.log(f"baseline {backup_id}: HCMS refused the button approval (HTTP {e.code})")
            return False, f"HCMS refused the approval (HTTP {e.code}); the diff may have changed since the scan"
        except (urllib.error.URLError, OSError, ValueError) as e:
            self.log(f"baseline {backup_id}: button approval call failed ({e})")
            return False, f"the approval call failed ({e})"
        self.log(f"baseline {backup_id} approved by the HCMS /isaac button, override={override}, hash={triage_hash[:12]}")
        return True, ""

    def publish_done(self, done):
        self._publish(done)

    def _publish(self, done):
        """Best effort: a failed tile update never undoes or hides an approval."""
        folder = os.path.join(self.agents, "grok-approver")
        try:
            approvalboard.update(folder, done)
            env = {k: v for k, v in os.environ.items() if not k.startswith("SUPERVISOR_")}
            subprocess.run(["bash", os.path.join(folder, "publish.sh")], capture_output=True, timeout=60,
                           stdin=subprocess.DEVNULL, env=env, check=True)
        except (OSError, subprocess.SubprocessError) as e:
            self.log(f"approvals board not published: {e}")
