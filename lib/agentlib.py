"""lib/agentlib.py -- shared helpers for the Python agents on CT 107.

Import it with:
    import os, sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib"))
    import agentlib

What lives here is what the agents used to copy into each file:
  load_env(keys=None)   agent.env as a dict; the process environment wins, as every copy did
  env_value(key)        one setting, "" when unset
  logger(tag)           print-style logger: "<iso time>: [tag] message"
  kuma_push(var, ...)   push an Uptime Kuma monitor named by its agent.env variable
  discord_post(var, text)  post to a Discord channel webhook named by its agent.env variable
  registry()            agents.json, the one list of agents (see bin/agents)
  load_prompt(path)     a AGENTS.md with its `@path` import lines expanded (the local model's view of
                        what an outside CLI expands itself)
  ack_set/ack_for/acks  alarm acknowledgments (pending_review, active_review, handled) that the
                        supervisor writes and the agents read; one file, state/acks.json (see bin/ack)
"""
import fcntl as _fcntl
import fnmatch as _fnmatch
import datetime as _dt
import json as _json
import os as _os
import re as _re
import sys as _sys
import subprocess as _subprocess
import urllib.parse as _parse
import urllib.request as _request

AGENTS_DIR = _os.environ.get("AGENTS_DIR", "/home/agent/agents")
AGENT_ENV = _os.environ.get("AGENT_ENV", "/home/agent/.config/agent.env")
_LINE = _re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)")


def load_env(keys=None, path=None):
    """Settings from agent.env, overridden by the process environment.

    keys: only these names (llm-report reads a fixed set); None = everything in the file plus the
    environment.
    """
    out = {}
    try:
        with open(path or AGENT_ENV) as f:
            for line in f:
                m = _LINE.match(line)
                if m and (keys is None or m.group(1) in keys):
                    out[m.group(1)] = m.group(2).strip().strip("'\"")
    except OSError:
        pass
    for k, v in _os.environ.items():
        if (keys is None or k in keys) and v:
            out[k] = v
    return out


def env_value(key, default=""):
    return load_env(keys=(key,)).get(key, default)


def logger(tag):
    def log(msg):
        print(f"{_dt.datetime.now().astimezone().isoformat(timespec='seconds')}: [{tag}] {msg}", flush=True)
    return log


def kuma_push(var, status="up", msg="ok", timeout=10):
    """Push the Kuma monitor whose URL is agent.env's `var`. Returns False on any failure, never raises."""
    url = env_value(var).strip()
    if not url:
        return False
    q = _parse.urlencode({"status": status, "msg": str(msg)[:400]})
    try:
        _request.urlopen(f"{url.split('?')[0]}?{q}", timeout=timeout).read()
        return True
    except Exception:
        return False


def discord_post(var, text, username="agent-box", timeout=10):
    """Post `text` to the Discord channel webhook whose URL is agent.env's `var` (agent-box-platform 0018: alerts that are
    not outages go here, not to Kuma). Returns False on any failure, never raises; mentions are switched off."""
    url = env_value(var).strip()
    if not url:
        return False
    body = _json.dumps({"content": str(text)[:1900], "username": username, "allowed_mentions": {"parse": []}}).encode()
    req = _request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "agent-box/1.0"})
    try:
        _request.urlopen(req, timeout=timeout).read()
        return True
    except Exception:
        return False


def registry(path=None):
    with open(path or _os.path.join(AGENTS_DIR, "agents.json")) as f:
        return _json.load(f)["agents"]


def load_prompt(path, _depth=0):
    """Read a prompt file and expand lines that are exactly `@relative/or/absolute/path`, the import syntax
    formerly expanded by the outside CLI for AGENTS.md. Relative paths resolve against the importing file's folder."""
    base = _os.path.dirname(_os.path.abspath(path))
    out = []
    with open(path) as f:
        for line in f:
            m = _re.fullmatch(r"@(\S+)\s*", line)
            if m and _depth < 3:
                out.append(load_prompt(_os.path.join(base, m.group(1)), _depth + 1).rstrip("\n") + "\n")
            else:
                out.append(line)
    return "".join(out)


# ---------------------------------------------------------------- alarm acknowledgments
# Keys are "<agent>:<alarm id>". The alarm id is what the agent shows in its reports: a story id for
# attack-stories, "<rule id>|<host>" for wazuh-triage, the report name for mikrotik-audit. An id may be a
# glob ("5763|*") to cover several alarms. Agents read with ack_for(); only the supervisor writes.
ACK_STATUSES = ("pending_review", "active_review", "handled")
ACK_LABELS = {"pending_review": "pending review", "active_review": "active review", "handled": "handled"}


def _ack_path():
    return _os.path.join(_os.environ.get("AGENTS_DIR", AGENTS_DIR), "state", "acks.json")


def acks(agent=None):
    """All acknowledgments, or one agent's, as {alarm id: record}."""
    try:
        with open(_ack_path()) as f:
            data = _json.load(f)
    except (OSError, ValueError):
        data = {}
    if agent is None:
        return data
    pre = agent + ":"
    return {k[len(pre):]: v for k, v in data.items() if k.startswith(pre)}


def ack_for(agent, alarm_id):
    """The acknowledgment that covers this alarm (exact id first, then the newest matching glob), or None."""
    mine = acks(agent)
    if alarm_id in mine:
        return mine[alarm_id]
    hits = [v for k, v in mine.items() if any(c in k for c in "*?[") and _fnmatch.fnmatchcase(alarm_id, k)]
    return max(hits, key=lambda v: v.get("at", "")) if hits else None


def ack_set(agent, alarm_id, status, note="", by="supervisor"):
    """Record an acknowledgment (status in ACK_STATUSES) or remove it (status "clear"). Returns the record."""
    status = status.strip().lower().replace(" ", "_").replace("-", "_")
    if status not in ACK_STATUSES + ("clear",):
        raise ValueError("status must be one of " + ", ".join(ACK_STATUSES + ("clear",)))
    if not _re.fullmatch(r"[A-Za-z0-9_.-]+", agent or "") or not alarm_id or len(alarm_id) > 200 \
            or any(c in alarm_id for c in "\n\r"):
        raise ValueError("bad agent name or alarm id")
    path = _ack_path()
    _os.makedirs(_os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "w") as lk:
        _fcntl.flock(lk, _fcntl.LOCK_EX)
        data = acks()
        key = f"{agent}:{alarm_id}"
        now = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
        if status == "clear":
            rec = data.pop(key, None)
        else:
            old = data.get(key, {})
            hist = (old.get("history", []) + ([{k: old[k] for k in ("status", "at") if k in old}] if old else []))[-10:]
            rec = {"status": status, "note": str(note)[:500], "by": by, "at": now, "history": hist}
            data[key] = rec
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(data, f, indent=1, sort_keys=True)
        _os.replace(tmp, path)
    if status != "clear":
        _on_ack(agent)
    return rec


def _on_ack(agent):
    """Run the agent's agents.json "on_ack" script, so an ack takes effect now and not at its next run.
    Best effort: the ack is already recorded, and a failing hook never undoes or hides it."""
    root = _os.environ.get("AGENTS_DIR", AGENTS_DIR)
    try:
        hook = registry(_os.path.join(root, "agents.json")).get(agent, {}).get("on_ack")
        if hook:
            _subprocess.run([_sys.executable, _os.path.join(root, agent, hook)], timeout=20, check=False,
                            stdout=_subprocess.DEVNULL, stderr=_subprocess.DEVNULL)
    except Exception:
        pass


def _when(ts):
    """ISO timestamp (Wazuh '...Z' or '+0000' forms too) -> aware datetime, or None."""
    if not ts:
        return None
    s = str(ts).strip().replace("Z", "+00:00")
    s = _re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)
    try:
        d = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)


def apply_acks(agent, items, id_key="id", time_key="latest"):
    """Attach each item's acknowledgment and drop the ones the admin marked handled that show no activity since.

    Adds `ack` (a readable status) and `ack_note` to acknowledged items. A handled item whose `time_key` is
    after the ack stays in, with ack_note saying so. Returns (kept, dropped_count)."""
    kept, dropped = [], 0
    for it in items:
        rec = ack_for(agent, str(it.get(id_key, "")))
        if rec:
            last, at = _when(it.get(time_key)), _when(rec.get("at"))
            if rec["status"] == "handled" and last and at and last <= at:
                dropped += 1
                continue
            it = dict(it, ack=ACK_LABELS[rec["status"]], ack_note=rec.get("note", ""))
            if rec["status"] == "handled":
                it["ack_note"] = f"new activity after it was marked handled at {rec['at']}. " + it["ack_note"]
        kept.append(it)
    return kept, dropped
