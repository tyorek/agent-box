#!/usr/bin/env python3
"""/ana broadened fix-plan executor & pending-plan store (lab-automation-plan 0004, 0008, 0039).

Executes structured JSON fix plans across CT 107 (local / allowlist), HCMS API, MikroTik fabric,
and lab SSH hosts with code-enforced safety gates:
  1. Pre-change backup (HCMS auto_baseline=false for managed devices; timestamped .bak for local edits)
  2. Catastrophic-command blocklist (rm -rf /, mkfs, dd of=/dev/, /system reset-configuration,
     management VLAN 99 / SSH / firewall lockout, pve/rb5009 shutdown/reboot, reading secrets)
  3. Step cap (<= 5), per-step timeout (60 s), stop-on-error, optional verify command
  4. Audit log to ana/actions.jsonl + change-window row to state/change-window.tsv on live writes
  5. Dry-run mode + pending-plan persistence (ana/pending_plans.json, 30-min TTL)
"""
import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import actions  # noqa: E402

DEFAULT_AGENTS = os.environ.get("AGENTS_DIR", os.path.dirname(HERE))
MAX_STEPS = 5
DEFAULT_STEP_TIMEOUT = 60
DEFAULT_PENDING_TTL = 1800  # 30 minutes
VALID_TRANSPORTS = ("local", "ssh", "mikrotik", "hcms", "allowlist")
HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

MIKROTIK_HOST_ENV = {
    "rb5009": "MIKROTIK_HOST",
    "rtr-homelab": "MIKROTIK_HOST",
    "rtr-homelab-cn-1": "MIKROTIK_HOST",
    "ag01": "AG01_HOST",
    "ag01-homelab": "AG01_HOST",
    "ag02": "AG02_HOST",
    "ag02-homelab": "AG02_HOST",
    "ag03": "AG03_HOST",
    "ag03-homelab": "AG03_HOST",
}

HCMS_MANAGED_HOSTS = {
    "rb5009", "rtr-homelab", "ag01", "ag01-homelab", "ag02", "ag02-homelab",
    "ag03", "ag03-homelab", "fw-edge", "agents", "hcms",
}

PROTECTED_REBOOT_HOSTS = {"pve", "proxmox", "rb5009", "rtr-homelab", "rtr-homelab-cn-1", "fw-edge"}

BLOCKED_PATTERNS = [
    (re.compile(r"\brm\s+-[^\n]*r[^\n]*f[^\n]*\s+/(\s|\*|$)", re.I), "destructive rm -rf /"),
    (re.compile(r"\brm\s+-[^\n]*f[^\n]*r[^\n]*\s+/(\s|\*|$)", re.I), "destructive rm -fr /"),
    (re.compile(r"--no-preserve-root", re.I), "destructive --no-preserve-root"),
    (re.compile(r"\b(mkfs(\.[a-z0-9]+)?|mke2fs|wipefs|fdisk|parted)\b", re.I), "destructive disk/filesystem command"),
    (re.compile(r"\bdd\b[^\n]*\bof=/dev/", re.I), "destructive dd of=/dev/"),
    (re.compile(r"/system[\s/]+reset-configuration\b|\breset-configuration\b", re.I), "RouterOS /system reset-configuration"),
    (re.compile(r"\b(shutdown|poweroff|halt|init\s+0|telinit\s+0)\b", re.I), "host shutdown/poweroff"),
    (re.compile(r"\bsystemctl\s+(poweroff|halt)\b", re.I), "host poweroff/halt"),
    (re.compile(r"\b(ip\s+service\s+disable[^\n]*ssh|systemctl\s+(stop|disable|mask)\s+ssh|ufw\s+disable)\b", re.I), "disabling SSH / firewall"),
    (re.compile(r"\biptables\s+(-F|--flush|-P\s+INPUT\s+DROP)\b", re.I), "firewall lockout / flush"),
    (re.compile(r"(vlan[-_]?99|mgmt|management)[^\n]*(disable|remove|delete|down)|(disable|remove|delete|down)[^\n]*(vlan[-_]?99)", re.I),
     "disabling management VLAN 99"),
    (re.compile(r"\b(agent\.env|hcms\.env|/home/agent/\.config|id_ed25519|id_isaac_|id_hcms_|id_npm_|id_claude_|/etc/shadow|authorized_keys)\b", re.I),
     "reading or touching secrets/keys"),
    (re.compile(r"(^|[;&|]\s*)(printenv|env|export\s+-p)(\s*$|\s*[|>;])", re.I), "dumping environment secrets"),
    (re.compile(r"\$\{?[A-Z0-9_]*(TOKEN|SECRET|PASS|KEY)[A-Z0-9_]*\}?", re.I), "referencing secret environment variable"),
]

LOCAL_WRITE_RE = re.compile(r"(>>?|\bsed\s+-i|\btee\b|\bcp\b|\bmv\b|\btruncate\b|\bpython3?\b)", re.I)
FILE_PATH_RE = re.compile(r"(/home/agent/agents/[A-Za-z0-9._/@-]+)")


def _now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _now_hm() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M")


def _pending_path(agents_dir: str) -> str:
    return os.path.join(agents_dir, "ana", "pending_plans.json")


def _load_all_pending(agents_dir: str) -> dict:
    p = _pending_path(agents_dir)
    if not os.path.exists(p):
        return {}
    try:
        data = json.loads(open(p, encoding="utf-8").read())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_all_pending(agents_dir: str, data: dict) -> None:
    p = _pending_path(agents_dir)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = f"{p}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, p)


def _ttl(env: dict | None = None) -> float:
    e = env or os.environ
    try:
        return max(60.0, float(e.get("ANA_PENDING_TTL") or DEFAULT_PENDING_TTL))
    except ValueError:
        return float(DEFAULT_PENDING_TTL)


def save_pending(agents_dir: str, actor: str, plan: dict, question: str = "",
                 env: dict | None = None, now: float | None = None) -> bool:
    """Persist a non-empty pending plan for actor; prune expired entries."""
    steps = (plan or {}).get("steps") if isinstance(plan, dict) else None
    if not isinstance(steps, list) or not steps:
        return False
    ts = time.time() if now is None else float(now)
    ttl = _ttl(env)
    all_p = {k: v for k, v in _load_all_pending(agents_dir).items()
             if isinstance(v, dict) and (ts - float(v.get("saved_at") or 0)) <= ttl}
    key = (actor or "default").strip() or "default"
    all_p[key] = {
        "saved_at": ts,
        "saved_iso": _now_iso(),
        "question": (question or "")[:400],
        "summary": str(plan.get("summary") or "")[:300],
        "plan": plan,
    }
    _write_all_pending(agents_dir, all_p)
    return True


def load_pending(agents_dir: str, actor: str = "default",
                 env: dict | None = None, now: float | None = None) -> dict | None:
    ts = time.time() if now is None else float(now)
    ttl = _ttl(env)
    key = (actor or "default").strip() or "default"
    entry = _load_all_pending(agents_dir).get(key)
    if not isinstance(entry, dict):
        return None
    if (ts - float(entry.get("saved_at") or 0)) > ttl:
        return None
    plan = entry.get("plan")
    if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list) or not plan["steps"]:
        return None
    return entry


def clear_pending(agents_dir: str, actor: str = "default") -> bool:
    key = (actor or "default").strip() or "default"
    all_p = _load_all_pending(agents_dir)
    if key not in all_p:
        return False
    all_p.pop(key, None)
    _write_all_pending(agents_dir, all_p)
    return True


def extract_plan(text: str) -> tuple[str, dict | None]:
    """Extract and strip a trailing fenced ana-plan (or json with steps) block."""
    if not text:
        return "", None
    bt = chr(96) * 3
    m = re.search(bt + r"ana-plan\s*\n(.*?)" + bt + r"\s*$", text, re.S | re.I)
    if not m:
        m = re.search(bt + r"json\s*\n(\s*\{[^\n]*\"steps\".*?)" + bt + r"\s*$", text, re.S | re.I)
    if not m:
        return text.strip(), None
    raw = m.group(1).strip()
    clean = (text[:m.start()] + text[m.end():]).strip()
    try:
        plan = json.loads(raw)
        if isinstance(plan, dict) and isinstance(plan.get("steps"), list):
            return clean, plan
    except ValueError:
        pass
    return clean, None


def check_command_safety(host: str, transport: str, command: str) -> tuple[bool, str]:
    """Code-enforced catastrophic-command blocklist."""
    if transport not in VALID_TRANSPORTS:
        return False, f"invalid transport '{transport}' (allowed: {', '.join(VALID_TRANSPORTS)})"
    if host and not HOST_RE.fullmatch(host):
        return False, f"invalid host name '{host}'"
    cmd = (command or "").strip()
    if not cmd and transport != "hcms":
        return False, "empty command"
    for pat, label in BLOCKED_PATTERNS:
        if pat.search(cmd):
            return False, f"refused by catastrophic-command blocklist ({label})"
    hl = (host or "").lower()
    if hl in PROTECTED_REBOOT_HOSTS and re.search(r"\b(reboot|systemctl\s+reboot|/system[\s/]+reboot)\b", cmd, re.I):
        return False, f"refused: rebooting protected host '{host}'"
    return True, ""


def _resolve_mikrotik_host(host: str, env: dict) -> str:
    hl = (host or "").lower()
    if hl in MIKROTIK_HOST_ENV:
        return env.get(MIKROTIK_HOST_ENV[hl]) or host
    return host


def _backup_local_files(command: str, agents_dir: str, dry_run: bool) -> list[str]:
    if not LOCAL_WRITE_RE.search(command or ""):
        return []
    backed = []
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    root = os.path.realpath(agents_dir)
    for m in FILE_PATH_RE.finditer(command):
        path = m.group(1)
        if ".bak-" in path or not os.path.isfile(path):
            continue
        rp = os.path.realpath(path)
        if not rp.startswith(root + os.sep):
            continue
        bak = f"{rp}.bak-ana-{stamp}"
        if not dry_run:
            try:
                shutil.copy2(rp, bak)
                backed.append(bak)
            except OSError:
                pass
        else:
            backed.append(f"{bak} (dry-run)")
    return backed


def _append_change_window(agents_dir: str, actor: str, hosts: list[str], summary: str,
                          start_ts: str, end_ts: str) -> None:
    cw = os.path.join(agents_dir, "state", "change-window.tsv")
    try:
        os.makedirs(os.path.dirname(cw), exist_ok=True)
        h_str = ", ".join(sorted(set(h for h in hosts if h))) or "CT 107 agents"
        what = re.sub(r"[\t\r\n]+", " ", summary or "/ana fix plan")[:320]
        row = f"{start_ts}\t{end_ts}\tana (for {actor})\t{h_str}\t{what}\tlab-automation-plan 0039\n"
        with open(cw, "a", encoding="utf-8") as fh:
            fh.write(row)
    except OSError:
        pass


def _audit_step(agents_dir: str, record: dict) -> None:
    path = os.path.join(agents_dir, "ana", "actions.jsonl")
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _run_transport(transport: str, host: str, command: str, agents_dir: str, actor: str,
                   env: dict, timeout: int, dry_run: bool, runner) -> tuple[bool, int, str]:
    if transport == "allowlist":
        cmd = command.strip()
        if cmd.startswith("/ana run "):
            cmd = cmd[len("/ana run "):].strip()
        try:
            toks = shlex.split(cmd)
        except ValueError:
            toks = cmd.split()
        if not toks:
            return False, 2, "empty allowlist command"
        res = actions.execute(toks[0], toks[1:], agents_dir=agents_dir, actor=actor,
                              dry_run=dry_run, env=env, runner=runner)
        return bool(res.get("ok")), (0 if res.get("ok") else 1), actions._redact(str(res.get("message") or ""))

    if transport == "hcms":
        res = actions.execute("rerun-backup", [host], agents_dir=agents_dir, actor=actor,
                              dry_run=dry_run, env=env, runner=runner)
        return bool(res.get("ok")), (0 if res.get("ok") else 1), actions._redact(str(res.get("message") or ""))

    if dry_run:
        return True, 0, f"dry-run: would run [{transport}@{host or 'agents'}]: {command}"

    if transport == "local":
        argv = ["/bin/bash", "-lc", command]
        cwd = agents_dir
    elif transport == "mikrotik":
        target_host = _resolve_mikrotik_host(host, env)
        key = env.get("ANA_MIKROTIK_KEY") or env.get("SSH_KEY") or "/home/agent/.ssh/id_ed25519"
        user = env.get("ANA_MIKROTIK_USER") or "agent"
        argv = ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=yes", f"{user}@{target_host}", command]
        cwd = agents_dir
    elif transport == "ssh":
        key = env.get("ANA_SSH_KEY") or env.get("SSH_KEY") or "/home/agent/.ssh/id_ed25519"
        user = env.get("ANA_SSH_USER") or "agent"
        argv = ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=yes", f"{user}@{host}", command]
        cwd = agents_dir
    else:
        return False, 2, f"unsupported transport: {transport}"

    try:
        p = runner(argv, cwd=cwd, env=env, capture_output=True, text=True,
                   timeout=timeout, stdin=subprocess.DEVNULL, shell=False)
    except subprocess.TimeoutExpired:
        return False, 124, f"timed out after {timeout} s"
    except OSError as exc:
        return False, 127, f"execution failed: {exc}"
    out = actions._redact(((p.stdout or "") + "\n" + (p.stderr or "")).strip())[-600:]
    return p.returncode == 0, int(p.returncode), out


def execute_plan(plan: dict, agents_dir: str = DEFAULT_AGENTS, actor: str = "cli",
                 env: dict | None = None, dry_run: bool = False,
                 runner=subprocess.run, backup_fn=None) -> dict:
    """Validate and execute a structured /ana fix plan with all safety gates."""
    env = dict(os.environ if env is None else env)
    summary = str((plan or {}).get("summary") or "").strip()
    steps = (plan or {}).get("steps") if isinstance(plan, dict) else None
    if not isinstance(steps, list) or not steps:
        return {"ok": True, "dry_run": dry_run, "summary": summary, "steps_run": [],
                "backups": [], "change_window_logged": False, "message": "No executable steps in plan."}
    if len(steps) > MAX_STEPS:
        msg = f"Refused: plan has {len(steps)} steps (max {MAX_STEPS} per call)."
        _audit_step(agents_dir, {"ts": _now_iso(), "actor": actor, "action": "fix-plan",
                                 "status": "refused", "detail": msg})
        return {"ok": False, "dry_run": dry_run, "summary": summary, "steps_run": [],
                "backups": [], "change_window_logged": False, "message": msg}

    for idx, st in enumerate(steps, 1):
        if not isinstance(st, dict):
            return {"ok": False, "dry_run": dry_run, "summary": summary, "steps_run": [],
                    "backups": [], "change_window_logged": False,
                    "message": f"Refused: step {idx} is not an object."}
        host = str(st.get("host") or "agents").strip()
        transport = str(st.get("transport") or "local").strip().lower()
        command = str(st.get("command") or "").strip()
        verify = str(st.get("verify") or "").strip()
        ok_s, why = check_command_safety(host, transport, command)
        if not ok_s:
            msg = f"Step {idx} refused: {why}"
            _audit_step(agents_dir, {"ts": _now_iso(), "actor": actor, "action": "fix-plan",
                                     "step": idx, "host": host, "transport": transport,
                                     "command": actions._redact(command), "status": "refused", "detail": msg})
            return {"ok": False, "dry_run": dry_run, "summary": summary, "steps_run": [],
                    "backups": [], "change_window_logged": False, "message": msg}
        if verify:
            ok_v, why_v = check_command_safety(host, transport if transport != "allowlist" else "local", verify)
            if not ok_v:
                msg = f"Step {idx} verify refused: {why_v}"
                _audit_step(agents_dir, {"ts": _now_iso(), "actor": actor, "action": "fix-plan",
                                         "step": idx, "host": host, "status": "refused", "detail": msg})
                return {"ok": False, "dry_run": dry_run, "summary": summary, "steps_run": [],
                        "backups": [], "change_window_logged": False, "message": msg}

    timeout = int(env.get("ANA_STEP_TIMEOUT") or DEFAULT_STEP_TIMEOUT)
    start_ts = _now_hm()
    backed_devices: set[str] = set()
    backups: list[dict] = []
    results: list[dict] = []
    hosts_touched: list[str] = []
    any_live_write = False
    overall_ok = True

    for idx, st in enumerate(steps, 1):
        host = str(st.get("host") or "agents").strip()
        transport = str(st.get("transport") or "local").strip().lower()
        command = str(st.get("command") or "").strip()
        verify = str(st.get("verify") or "").strip()
        rollback = str(st.get("rollback") or "").strip()
        bdev = str(st.get("backup_device") or "").strip()
        if not bdev and transport in ("mikrotik", "ssh") and host.lower() in HCMS_MANAGED_HOSTS:
            bdev = host

        step_backup = None
        if bdev and bdev.lower() not in backed_devices and transport != "hcms":
            if backup_fn is not None:
                bres = backup_fn(bdev, dry_run)
            else:
                bres = actions.execute("rerun-backup", [bdev], agents_dir=agents_dir,
                                       actor=actor, dry_run=dry_run, env=env, runner=runner)
            step_backup = {"type": "hcms", "device": bdev, "ok": bool(bres.get("ok")),
                           "message": actions._redact(str(bres.get("message") or ""))}
            backups.append(step_backup)
            backed_devices.add(bdev.lower())
            if not step_backup["ok"]:
                overall_ok = False
                rec = {"ts": _now_iso(), "actor": actor, "action": "fix-plan", "step": idx,
                       "host": host, "transport": transport, "command": actions._redact(command),
                       "backup": step_backup, "exit_code": None, "status": "backup-failed",
                       "detail": step_backup["message"], "rollback": rollback}
                _audit_step(agents_dir, rec)
                results.append(rec)
                break

        if transport == "local":
            local_baks = _backup_local_files(command, agents_dir, dry_run)
            if local_baks:
                step_backup = {"type": "local-bak", "files": local_baks, "ok": True}
                backups.append(step_backup)

        hosts_touched.append(host)
        if not dry_run:
            any_live_write = True
        ok_run, rc, out = _run_transport(transport, host, command, agents_dir, actor, env, timeout, dry_run, runner)

        verify_res = None
        if ok_run and verify:
            v_transport = "local" if transport in ("allowlist", "hcms") else transport
            v_ok, v_rc, v_out = _run_transport(v_transport, host, verify, agents_dir, actor, env, timeout, dry_run, runner)
            verify_res = {"ok": v_ok, "exit_code": v_rc, "output": v_out}
            if not v_ok:
                ok_run = False

        rec = {
            "ts": _now_iso(),
            "actor": actor,
            "action": "fix-plan",
            "plan_summary": summary[:200],
            "step": idx,
            "host": host,
            "transport": transport,
            "command": actions._redact(command),
            "backup": step_backup,
            "exit_code": rc,
            "output": out,
            "verify": verify_res,
            "rollback": rollback,
            "status": "dry-run" if dry_run else ("ok" if ok_run else "error"),
        }
        _audit_step(agents_dir, rec)
        results.append(rec)
        if not ok_run:
            overall_ok = False
            break

    cw_logged = False
    if any_live_write and not dry_run:
        end_ts = dt.datetime.now().strftime("%H:%M")
        status_word = "ok" if overall_ok else "stopped-on-error"
        _append_change_window(agents_dir, actor, hosts_touched,
                              f"/ana fix ({status_word}, {len(results)}/{len(steps)} steps): {summary}",
                              start_ts, end_ts)
        cw_logged = True

    msg = (f"Dry-run validated {len(results)}/{len(steps)} step(s)." if dry_run
           else (f"Executed {len(results)}/{len(steps)} step(s) successfully." if overall_ok
                 else f"Stopped on error at step {len(results)}/{len(steps)}."))
    return {
        "ok": overall_ok,
        "dry_run": dry_run,
        "summary": summary,
        "steps_run": results,
        "backups": backups,
        "change_window_logged": cw_logged,
        "message": msg,
    }


def format_execution_result(res: dict) -> str:
    bt = chr(96)
    tag = "Dry-run" if res.get("dry_run") else ("Applied" if res.get("ok") else "Stopped on error")
    lines = [f"### /ana Fix Execution ({tag})", f"- **Result:** {res.get('message')}"]
    if res.get("summary"):
        lines.append(f"- **Plan:** {res['summary']}")
    for b in res.get("backups") or []:
        if b.get("type") == "hcms":
            lines.append(f"- **Pre-change HCMS backup ({b['device']}):** {'OK' if b['ok'] else 'FAILED'} — {b.get('message')}")
        elif b.get("type") == "local-bak":
            lines.append(f"- **Local backup:** {', '.join(b.get('files') or [])}")
    for st in res.get("steps_run") or []:
        line = f"- **Step {st['step']}** [{st['transport']}@{st['host']}] {bt}{st['command']}{bt} -> **{st['status']}** (exit {st['exit_code']})"
        if st.get("output"):
            line += f": {bt}{st['output'][:220]}{bt}"
        lines.append(line)
        v = st.get("verify")
        if v:
            lines.append(f"  - Verify: {'PASS' if v['ok'] else 'FAIL'} (exit {v['exit_code']})" +
                         (f" {bt}{v['output'][:180]}{bt}" if v.get("output") else ""))
        if st.get("rollback"):
            lines.append(f"  - Rollback: {bt}{st['rollback']}{bt}")
    if res.get("change_window_logged"):
        lines.append(f"- **Audit:** logged to {bt}ana/actions.jsonl{bt} and {bt}state/change-window.tsv{bt}.")
    return "\n".join(lines)
