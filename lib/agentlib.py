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
  registry()            agents.json, the one list of agents (see bin/agents)
"""
import datetime as _dt
import json as _json
import os as _os
import re as _re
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


def registry(path=None):
    with open(path or _os.path.join(AGENTS_DIR, "agents.json")) as f:
        return _json.load(f)["agents"]
