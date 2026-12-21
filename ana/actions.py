#!/usr/bin/env python3
"""/ana reversible allowlisted actions (lab-automation-plan 0004, 0008, 0039).

Code-enforced allowlist of ONLY four reversible recovery actions:
  1. rerun-agent <agent_name>
  2. restart-service <service_name>
  3. rerun-backup <device>
  4. ack-alarm <source> <alarm_id> [reason...]

Anything outside these four actions (config edits, reboots, arbitrary commands,
bad characters, unknown targets) is refused in code and requires the admin's approval.
Every attempt is logged to <agents_dir>/ana/actions.jsonl.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import urllib.error

HERE = os.path.dirname(os.path.realpath(__file__))
DEFAULT_AGENTS = os.environ.get("AGENTS_DIR", os.path.dirname(HERE))

ALLOWED_ACTIONS = ("rerun-agent", "restart-service", "rerun-backup", "ack-alarm")
ALLOWED_SERVICES = ("wazuh-agent.service", "cron.service", "supervisor-chat.service")
SERVICE_ALIASES = {s.removesuffix(".service"): s for s in ALLOWED_SERVICES}

AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DEVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ALARM_RE = re.compile(r"^[A-Za-z0-9_.:|*@/-]{1,120}$")
BAD_SHELL_RE = re.compile(r"[;&|\x60$<>\\()\n\r]")

RESTART_WRAPPER = os.environ.get("ANA_RESTART_WRAPPER", "/usr/local/sbin/ana-restart-service")


def _now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _redact(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 [REDACTED]", text)
    text = re.sub(
        r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*|\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"\1\2[REDACTED]",
        text,
    )
    return text


def allowlisted_agents(agents_dir: str) -> list[str]:
    """Return sorted list of real CT 107 agents from agents.json that have an existing run.sh."""
    path = os.path.join(agents_dir, "agents.json")
    names: list[str] = []
    try:
        data = json.load(open(path, encoding="utf-8"))
        raw = data.get("agents") or []
        for item in raw:
            name = item["name"] if isinstance(item, dict) else str(item)
            if AGENT_RE.fullmatch(name):
                run_sh = os.path.realpath(os.path.join(agents_dir, name, "run.sh"))
                base = os.path.realpath(agents_dir)
                if run_sh.startswith(base + os.sep) and os.path.isfile(run_sh):
                    names.append(name)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return sorted(set(names))


def audit_log(agents_dir: str, actor: str, action: str, target: str, status: str, detail: str) -> None:
    log_path = os.path.join(agents_dir, "ana", "actions.jsonl")
    rec = {
        "ts": _now_iso(),
        "actor": (actor or "cli")[:40],
        "action": (action or "")[:40],
        "target": (target or "")[:160],
        "status": status,
        "detail": _redact(detail or "")[:400],
    }
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _refuse(agents_dir: str, actor: str, action: str, target: str, msg: str) -> dict:
    audit_log(agents_dir, actor, action, target, "refused", msg)
    return {"ok": False, "status": "refused", "action": action, "target": target, "message": msg}


def _verify_alarm_exists(agents_dir: str, source: str, alarm_id: str) -> tuple[bool, str]:
    """Verify the alarm/story ID actually exists in CT 107's local data before acknowledging."""
    if source == "attack-stories":
        path = os.path.join(agents_dir, "attack-stories", "stories.jsonl")
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if str(rec.get("id", "")) == alarm_id:
                        return True, "verified in attack-stories/stories.jsonl"
        except OSError:
            return False, "attack-stories/stories.jsonl is not readable"
        return False, f"story id '{alarm_id}' not found in attack-stories/stories.jsonl"

    if source == "anomaly-engine":
        path = os.path.join(agents_dir, "anomaly-engine", "findings.jsonl")
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if alarm_id in line:
                        return True, "verified in anomaly-engine/findings.jsonl"
        except OSError:
            pass

    acks_path = os.path.join(agents_dir, "state", "acks.json")
    try:
        acks = json.load(open(acks_path, encoding="utf-8"))
        if isinstance(acks, dict) and f"{source}:{alarm_id}" in acks:
            return True, "verified in state/acks.json"
    except (OSError, ValueError):
        pass

    for sub in ("reports", "logs"):
        d = os.path.join(agents_dir, source, sub)
        if not os.path.isdir(d):
            continue
        try:
            files = sorted(
                (os.path.join(d, fn) for fn in os.listdir(d) if os.path.isfile(os.path.join(d, fn))),
                key=os.path.getmtime,
                reverse=True,
            )[:8]
        except OSError:
            files = []
        for fp in files:
            try:
                with open(fp, encoding="utf-8", errors="replace") as f:
                    if alarm_id in f.read(250_000):
                        return True, f"verified in {os.path.relpath(fp, agents_dir)}"
            except OSError:
                continue
    return False, f"could not verify alarm id '{alarm_id}' in {source}"


def _run_rerun_agent(agents_dir: str, target: str, actor: str, env: dict, runner, dry_run: bool) -> dict:
    if not target or BAD_SHELL_RE.search(target) or not AGENT_RE.fullmatch(target):
        return _refuse(agents_dir, actor, "rerun-agent", target, f"Refused: invalid agent name '{target}'.")
    valid = allowlisted_agents(agents_dir)
    if target not in valid:
        return _refuse(
            agents_dir, actor, "rerun-agent", target,
            f"Refused: '{target}' is not an allowlisted CT 107 agent ({', '.join(valid) or 'none'}).",
        )
    run_sh = os.path.join(agents_dir, target, "run.sh")
    if dry_run:
        msg = f"Dry run: would execute {run_sh} as agent."
        audit_log(agents_dir, actor, "rerun-agent", target, "dry-run", msg)
        return {"ok": True, "status": "dry-run", "action": "rerun-agent", "target": target, "message": msg}
    try:
        p = runner(
            [run_sh],
            cwd=os.path.join(agents_dir, target),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            stdin=subprocess.DEVNULL,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        msg = f"Agent '{target}' timed out after 180 s."
        audit_log(agents_dir, actor, "rerun-agent", target, "error", msg)
        return {"ok": False, "status": "error", "action": "rerun-agent", "target": target, "message": msg}
    except OSError as exc:
        msg = f"Could not execute {run_sh}: {exc}"
        audit_log(agents_dir, actor, "rerun-agent", target, "error", msg)
        return {"ok": False, "status": "error", "action": "rerun-agent", "target": target, "message": msg}
    out = _redact(((p.stdout or "") + "\n" + (p.stderr or "")).strip())[-350:]
    if p.returncode == 0:
        msg = f"Reran agent '{target}' (exit 0)." + (f" Output: {out}" if out else "")
        audit_log(agents_dir, actor, "rerun-agent", target, "ok", msg)
        return {"ok": True, "status": "ok", "action": "rerun-agent", "target": target, "message": msg}
    msg = f"Agent '{target}' exited {p.returncode}." + (f" Output: {out}" if out else "")
    audit_log(agents_dir, actor, "rerun-agent", target, "error", msg)
    return {"ok": False, "status": "error", "action": "rerun-agent", "target": target, "message": msg}


def _run_restart_service(agents_dir: str, target: str, actor: str, env: dict, runner, dry_run: bool) -> dict:
    if not target or BAD_SHELL_RE.search(target):
        return _refuse(agents_dir, actor, "restart-service", target, f"Refused: invalid service name '{target}'.")
    svc = SERVICE_ALIASES.get(target, target)
    if svc not in ALLOWED_SERVICES:
        return _refuse(
            agents_dir, actor, "restart-service", target,
            f"Refused: '{target}' is not in the reversible service allowlist ({', '.join(ALLOWED_SERVICES)}); requires the admin's approval.",
        )
    wrapper = env.get("ANA_RESTART_WRAPPER") or RESTART_WRAPPER
    if dry_run:
        msg = f"Dry run: would run sudo -n {wrapper} {svc}."
        audit_log(agents_dir, actor, "restart-service", svc, "dry-run", msg)
        return {"ok": True, "status": "dry-run", "action": "restart-service", "target": svc, "message": msg}
    if not os.path.exists(wrapper):
        msg = f"Restart wrapper {wrapper} is not installed on this host; requires root setup or the admin's approval."
        audit_log(agents_dir, actor, "restart-service", svc, "error", msg)
        return {"ok": False, "status": "error", "action": "restart-service", "target": svc, "message": msg}
    try:
        p = runner(
            ["sudo", "-n", wrapper, svc],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            shell=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        msg = f"Restart of '{svc}' failed: {exc}"
        audit_log(agents_dir, actor, "restart-service", svc, "error", msg)
        return {"ok": False, "status": "error", "action": "restart-service", "target": svc, "message": msg}
    out = _redact(((p.stdout or "") + "\n" + (p.stderr or "")).strip())[-300:]
    if p.returncode == 0:
        msg = f"Restarted {svc}." + (f" ({out})" if out else "")
        audit_log(agents_dir, actor, "restart-service", svc, "ok", msg)
        return {"ok": True, "status": "ok", "action": "restart-service", "target": svc, "message": msg}
    msg = f"Could not restart {svc} (exit {p.returncode}): {out or 'permission denied'}"
    audit_log(agents_dir, actor, "restart-service", svc, "error", msg)
    return {"ok": False, "status": "error", "action": "restart-service", "target": svc, "message": msg}


def _run_rerun_backup(agents_dir: str, target: str, actor: str, env: dict, dry_run: bool, hcms_cls=None) -> dict:
    if not target or BAD_SHELL_RE.search(target) or not DEVICE_RE.fullmatch(target) or target in (".", ".."):
        return _refuse(agents_dir, actor, "rerun-backup", target, f"Refused: invalid device name '{target}'.")
    url = env.get("HCMS_URL", "")
    user = env.get("HCMS_USER", "")
    password = env.get("HCMS_PASSWORD", "")
    if not (url and user and password):
        msg = "HCMS_URL, HCMS_USER, or HCMS_PASSWORD is not configured in the environment."
        audit_log(agents_dir, actor, "rerun-backup", target, "error", msg)
        return {"ok": False, "status": "error", "action": "rerun-backup", "target": target, "message": msg}
    if dry_run:
        msg = f"Dry run: would trigger an on-demand HCMS backup for '{target}' (auto_baseline=false)."
        audit_log(agents_dir, actor, "rerun-backup", target, "dry-run", msg)
        return {"ok": True, "status": "dry-run", "action": "rerun-backup", "target": target, "message": msg}
    if hcms_cls is None:
        mt_bin = os.path.join(agents_dir, "mikrotik-audit", "bin")
        if mt_bin not in sys.path:
            sys.path.insert(0, mt_bin)
        from hcms_client import Hcms  # noqa: E402
        hcms_cls = Hcms
    timeout = float(env.get("HCMS_JOB_TIMEOUT", "180"))
    poll = float(env.get("HCMS_POLL", "3"))
    api = hcms_cls(url)
    try:
        api.login(user, password)
        devices = api.call("GET", "/api/devices")
        hits = [
            d for d in devices
            if d.get("name") == target or d.get("id") == target
        ]
        if len(hits) != 1:
            msg = f"Refused: device '{target}' did not match a single active HCMS device (matches={len(hits)})."
            audit_log(agents_dir, actor, "rerun-backup", target, "refused", msg)
            return {"ok": False, "status": "refused", "action": "rerun-backup", "target": target, "message": msg}
        dev = hits[0]
        job = api.call("POST", f"/api/devices/{dev['id']}/backup", {"auto_baseline": False})
        deadline = time.monotonic() + timeout
        while job.get("status") not in ("succeeded", "failed", "cancelled"):
            if time.monotonic() > deadline:
                msg = f"HCMS backup job {job.get('id')} for '{dev['name']}' still {job.get('status')} after {int(timeout)} s."
                audit_log(agents_dir, actor, "rerun-backup", dev["name"], "error", msg)
                return {"ok": False, "status": "error", "action": "rerun-backup", "target": dev["name"], "message": msg}
            time.sleep(poll)
            job = api.call("GET", f"/api/jobs/{job['id']}")
    except urllib.error.HTTPError as exc:
        msg = f"HCMS refused backup for '{target}': HTTP {exc.code}."
        audit_log(agents_dir, actor, "rerun-backup", target, "error", msg)
        return {"ok": False, "status": "error", "action": "rerun-backup", "target": target, "message": msg}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        msg = f"HCMS unreachable for '{target}': {type(exc).__name__}."
        audit_log(agents_dir, actor, "rerun-backup", target, "error", msg)
        return {"ok": False, "status": "error", "action": "rerun-backup", "target": target, "message": msg}

    res = job.get("result") or {}
    if job.get("status") == "succeeded":
        msg = f"HCMS backup for '{dev['name']}' succeeded (version v{res.get('version')}, auto_baseline=false)."
        audit_log(agents_dir, actor, "rerun-backup", dev["name"], "ok", msg)
        return {"ok": True, "status": "ok", "action": "rerun-backup", "target": dev["name"], "message": msg, "job_id": job.get("id"), "version": res.get("version")}
    msg = f"HCMS backup for '{dev['name']}' {job.get('status')}: {job.get('message') or 'no detail'}."
    audit_log(agents_dir, actor, "rerun-backup", dev["name"], "error", msg)
    return {"ok": False, "status": "error", "action": "rerun-backup", "target": dev["name"], "message": msg}


def _run_ack_alarm(agents_dir: str, args: list[str], actor: str, env: dict, runner, dry_run: bool) -> dict:
    if len(args) < 2:
        return _refuse(agents_dir, actor, "ack-alarm", " ".join(args), "Refused: usage is ack-alarm <source> <alarm_id> [reason].")
    source, alarm_id = args[0], args[1]
    reason = " ".join(args[2:]).strip() or f"acknowledged via /ana by {actor}"
    target = f"{source}:{alarm_id}"
    if BAD_SHELL_RE.search(source) or BAD_SHELL_RE.search(alarm_id) or not AGENT_RE.fullmatch(source) or not ALARM_RE.fullmatch(alarm_id):
        return _refuse(agents_dir, actor, "ack-alarm", target, f"Refused: invalid source or alarm id '{target}'.")
    valid = allowlisted_agents(agents_dir)
    if valid and source not in valid:
        return _refuse(agents_dir, actor, "ack-alarm", target, f"Refused: unknown alarm source '{source}' (expected one of: {', '.join(valid)}).")
    ok, why = _verify_alarm_exists(agents_dir, source, alarm_id)
    if not ok:
        return _refuse(agents_dir, actor, "ack-alarm", target, f"Refused: {why}.")
    ack_bin = os.path.join(agents_dir, "bin", "ack")
    if dry_run:
        msg = f"Dry run: would acknowledge {target} as handled ({why})."
        audit_log(agents_dir, actor, "ack-alarm", target, "dry-run", msg)
        return {"ok": True, "status": "dry-run", "action": "ack-alarm", "target": target, "message": msg}
    child_env = dict(env)
    child_env["AGENTS_DIR"] = agents_dir
    child_env["ACK_BY"] = f"ana:{actor}"
    try:
        p = runner(
            [ack_bin, "set", source, alarm_id, "handled", reason[:240]],
            env=child_env,
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            shell=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        msg = f"Ack failed for {target}: {exc}"
        audit_log(agents_dir, actor, "ack-alarm", target, "error", msg)
        return {"ok": False, "status": "error", "action": "ack-alarm", "target": target, "message": msg}
    out = _redact(((p.stdout or "") + "\n" + (p.stderr or "")).strip())[-300:]
    if p.returncode == 0:
        msg = f"Acknowledged {target} as handled ({why}). {out}".strip()
        audit_log(agents_dir, actor, "ack-alarm", target, "ok", msg)
        return {"ok": True, "status": "ok", "action": "ack-alarm", "target": target, "message": msg}
    msg = f"bin/ack failed for {target} (exit {p.returncode}): {out}"
    audit_log(agents_dir, actor, "ack-alarm", target, "error", msg)
    return {"ok": False, "status": "error", "action": "ack-alarm", "target": target, "message": msg}


def describe_actions(agents_dir: str) -> dict:
    return {
        "allowlist": [
            {"action": "rerun-agent", "usage": "/ana run rerun-agent <agent_name>", "targets": allowlisted_agents(agents_dir)},
            {"action": "restart-service", "usage": "/ana run restart-service <service_name>", "targets": list(ALLOWED_SERVICES)},
            {"action": "rerun-backup", "usage": "/ana run rerun-backup <device>", "targets": "any active HCMS device (auto_baseline=false)"},
            {"action": "ack-alarm", "usage": "/ana run ack-alarm <source> <alarm_id> [reason]", "targets": "verified open alarm or attack-story id"},
        ],
        "note": "Anything outside these 4 reversible actions (config edits, reboots, firewall/rule changes, repo edits) is refused in code and requires the admin's approval.",
    }


def execute(action: str, args: list[str], agents_dir: str = DEFAULT_AGENTS, actor: str = "cli",
            env: dict | None = None, runner=subprocess.run, dry_run: bool = False, hcms_cls=None) -> dict:
    e = dict(os.environ if env is None else env)
    act = (action or "").strip().lower()
    target_str = " ".join(args)
    if act not in ALLOWED_ACTIONS:
        return _refuse(
            agents_dir, actor, act or "(empty)", target_str,
            f"Refused: '{action}' is outside /ana's 4-action reversible allowlist "
            f"({', '.join(ALLOWED_ACTIONS)}) and requires the admin's approval.",
        )
    if act == "rerun-agent":
        if len(args) != 1:
            return _refuse(agents_dir, actor, act, target_str, "Refused: usage is rerun-agent <agent_name>.")
        return _run_rerun_agent(agents_dir, args[0], actor, e, runner, dry_run)
    if act == "restart-service":
        if len(args) != 1:
            return _refuse(agents_dir, actor, act, target_str, "Refused: usage is restart-service <service_name>.")
        return _run_restart_service(agents_dir, args[0], actor, e, runner, dry_run)
    if act == "rerun-backup":
        if len(args) != 1:
            return _refuse(agents_dir, actor, act, target_str, "Refused: usage is rerun-backup <device>.")
        return _run_rerun_backup(agents_dir, args[0], actor, e, dry_run, hcms_cls=hcms_cls)
    return _run_ack_alarm(agents_dir, args, actor, e, runner, dry_run)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="/ana reversible allowlisted recovery actions")
    ap.add_argument("--agents-dir", default=DEFAULT_AGENTS)
    ap.add_argument("--actor", default="cli")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--list", action="store_true", help="list allowlisted actions and targets")
    ap.add_argument("action", nargs="?")
    ap.add_argument("args", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)

    if a.list or not a.action:
        info = describe_actions(a.agents_dir)
        if a.json:
            print(json.dumps(info, ensure_ascii=False))
        else:
            for item in info["allowlist"]:
                t = ", ".join(item["targets"]) if isinstance(item["targets"], list) else item["targets"]
                print(f"- {item['usage']}  [{t}]")
            print(info["note"])
        return 0

    res = execute(a.action, a.args, agents_dir=a.agents_dir, actor=a.actor, dry_run=a.dry_run)
    if a.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(res["message"])
    if res["ok"]:
        return 0
    return 2 if res["status"] == "refused" else 1


if __name__ == "__main__":
    sys.exit(main())
