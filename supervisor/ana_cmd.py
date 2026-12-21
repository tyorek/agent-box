"""/ana in Supervisor Chat (lab-automation-plan 0004, 0008, 0039).

- /ana <symptom or failure> [host=<host>] [hours=<n>]  -> diagnose + propose fix plan + ask to apply
- /ana apply [--dry-run] | /ana yes | /ana do it       -> execute pending fix plan with safety gates
- /ana cancel                                          -> drop pending fix plan
- /ana fix [--dry-run] <problem>                       -> one-shot diagnose + execute fix plan
- /ana actions                                         -> list the 4 fast allowlisted actions
- /ana run [--dry-run] <action> <target...>            -> run one of the 4 allowlisted actions
- /help                                                -> list Supervisor Chat commands
"""
import json, os, re, shlex, subprocess, sys

CMD = re.compile(r"^\s*/ana\b(.*)$", re.I | re.S)
HELP_CMD = re.compile(r"^\s*/help\s*$", re.I)
HOST = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
APPLY_WORDS = re.compile(r"^(apply|yes|do\s+it|fix\s+it|apply\s+the\s+fix|apply\s+fix)$", re.I)
PLAIN_APPLY = re.compile(r"^\s*(apply|yes(?:,\s*apply)?|do\s+it|apply\s+the\s+fix|apply\s+fix)\s*[.!]?\s*$", re.I)
USAGE = ("Ask `/ana <symptom or failure>` (optional `host=<host>`, `hours=<n>`), "
         "`/ana apply` to execute a pending fix plan, `/ana fix <problem>`, `/ana cancel`, "
         "`/ana actions`, or `/ana run <action> <target>`.")
HELP = """**Supervisor Chat commands**
- `/ana <symptom or failure> [host=<host>] [hours=<n>]`: diagnose a failure, recommend a concrete fix, and ask whether to apply it (or let you suggest another idea).
- `/ana apply [--dry-run]` (or `/ana yes`, `/ana do it`): execute the pending `/ana` fix plan with pre-change backup, catastrophic-command blocklist, verification, and audit logging.
- `/ana cancel`: discard the pending `/ana` fix plan.
- `/ana fix [--dry-run] <problem>`: one-shot diagnose and execute fix immediately (also triggered by clear plain-English fix intent).
- `/ana actions` / `/ana run [--dry-run] <action> <target...>`: fast 4-action reversible allowlist (`rerun-agent`, `restart-service`, `rerun-backup`, `ack-alarm`).
- `/isaac <plain English question>`: cybersecurity governance, compliance gaps, and vulnerabilities in plain English with fix recommendations (selective web lookup on CVEs/web=1); reply `/isaac apply` to run a pending fix or `/isaac cancel` to drop it.
- `/isaac SRC DST [time=ISO] [port=N] [ack=AGENT:ALARM_ID]`: strict IP-pair attribution.
- `/isaac backup DEVICE [run=BACKUP_ID]`: HCMS backup integrity and change attribution.
- `/web <request>`: lets this one answer use the internet tools.
- Baseline approval commands are handled by code.
Anything else is normal chat with the local model."""


def parse(rest):
    try:
        toks = shlex.split(rest)
    except ValueError:
        toks = rest.split()
    host, hours, web, words = None, None, False, []
    for t in toks:
        k, eq, v = t.partition("=")
        kl = k.lstrip("-").lower()
        if eq and kl in ("host", "hours", "web"):
            if kl == "host":
                if not HOST.match(v):
                    return None, "host= must be a host name. " + USAGE
                host = v
            elif kl == "web":
                web = v.lower() in ("1", "true", "yes", "on")
            else:
                try:
                    hours = float(v)
                except ValueError:
                    return None, "hours= must be a number. " + USAGE
                if not 0 < hours <= 24 * 30:
                    return None, "hours= must be between 0 and 720. " + USAGE
        else:
            words.append(t)
    q = " ".join(words).strip()
    if not q:
        return None, USAGE
    return (q, host, hours, web), None


def _has_pending(agents_dir, actor, env=None):
    ana_dir = os.path.join(agents_dir, "ana")
    if ana_dir not in sys.path:
        sys.path.insert(0, ana_dir)
    try:
        import executor
        return executor.load_pending(agents_dir, actor, env=env) is not None
    except Exception:
        return False


def _actions_list(agents_dir, env, runner):
    args = ["python3", os.path.join(agents_dir, "ana", "actions.py"), "--agents-dir", agents_dir, "--list", "--json"]
    try:
        p = runner(args, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL, env=env)
        data = json.loads(p.stdout or "")
    except Exception as exc:
        return f"/ana actions failed: {exc}", "ana actions error"
    lines = ["**/ana reversible allowlisted actions (code-enforced)**"]
    for item in data.get("allowlist") or []:
        t = ", ".join(item["targets"]) if isinstance(item.get("targets"), list) else str(item.get("targets") or "")
        lines.append(f"- `{item['usage']}` — {t}")
    if data.get("note"):
        lines.append(f"\n_{data['note']}_")
    return "\n".join(lines), "ana actions"


def _actions_run(toks, agents_dir, env, runner):
    dry = False
    rest = []
    for t in toks:
        if t == "--dry-run":
            dry = True
        else:
            rest.append(t)
    if not rest:
        return "Usage: `/ana run [--dry-run] <rerun-agent|restart-service|rerun-backup|ack-alarm> <target...>`", "ana action usage"
    action, act_args = rest[0], rest[1:]
    cmd = ["python3", os.path.join(agents_dir, "ana", "actions.py"), "--agents-dir", agents_dir, "--actor", "supervisor", "--json"]
    if dry:
        cmd.append("--dry-run")
    cmd += [action] + act_args
    try:
        p = runner(cmd, capture_output=True, text=True, timeout=200, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        return f"/ana run {action} timed out after 200 s.", "ana action timeout"
    except OSError as exc:
        return f"/ana run could not start: {exc}", "ana action error"
    try:
        r = json.loads(p.stdout or "")
    except ValueError:
        detail = ((p.stderr or "") + "\n" + (p.stdout or "")).strip()[:800]
        return f"/ana run failed (exit {p.returncode}):\n```\n{detail}\n```", "ana action error"
    tag = "OK" if r.get("ok") else "REFUSED/FAILED"
    return f"**/ana run {action}** [{tag}]: {r.get('message', '')}", f"ana action {r.get('status', 'err')}"


def _run_apply(agents_dir, actor, dry_run, env, runner):
    args = ["python3", os.path.join(agents_dir, "ana", "ana.py"), "--apply", "--agents-dir", agents_dir, "--actor", actor, "--json"]
    if dry_run:
        args.append("--dry-run")
    if web:
        args.append("--web")
    try:
        p = runner(args, capture_output=True, text=True, timeout=220, stdin=subprocess.DEVNULL, env=env)
        r = json.loads(p.stdout or "")
        return (r.get("report") or "Applied."), ("ana apply ok" if r.get("ok") else "ana apply err")
    except Exception as exc:
        return f"/ana apply failed: {exc}", "ana apply err"


def _run_cancel(agents_dir, actor, env, runner):
    args = ["python3", os.path.join(agents_dir, "ana", "ana.py"), "--cancel", "--agents-dir", agents_dir, "--actor", actor, "--json"]
    try:
        p = runner(args, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL, env=env)
        r = json.loads(p.stdout or "")
        return (r.get("report") or "Cancelled."), "ana cancel"
    except Exception as exc:
        return f"/ana cancel failed: {exc}", "ana cancel err"


def command(message, agents_dir, env=None, runner=subprocess.run, actor="supervisor"):
    if HELP_CMD.match(message or ""):
        return HELP, "help"
    m = CMD.match(message or "")
    if not m:
        if PLAIN_APPLY.match(message or "") and _has_pending(agents_dir, actor, env=env):
            return _run_apply(agents_dir, actor, False, env, runner)
        return None
    raw_rest = m.group(1).strip()
    if not raw_rest:
        return USAGE, "ana usage"
    try:
        toks = shlex.split(raw_rest)
    except ValueError:
        toks = raw_rest.split()
    head = toks[0].lower() if toks else ""
    if head in ("actions", "list") and len(toks) == 1:
        return _actions_list(agents_dir, env, runner)
    if head == "run":
        return _actions_run(toks[1:], agents_dir, env, runner)
    if head == "cancel" and len(toks) == 1:
        return _run_cancel(agents_dir, actor, env, runner)
    non_flag = [t for t in toks if t != "--dry-run"]
    dry_run = "--dry-run" in toks
    if non_flag and APPLY_WORDS.fullmatch(" ".join(non_flag)):
        return _run_apply(agents_dir, actor, dry_run, env, runner)

    force_fix = False
    if head == "fix":
        force_fix = True
        rest_toks = [t for t in toks[1:] if t != "--dry-run"]
        raw_rest = " ".join(rest_toks).strip()
        if not raw_rest:
            return "Usage: `/ana fix [--dry-run] <problem>`", "ana usage"

    parsed, err = parse(raw_rest)
    if err:
        return err, "ana usage"
    q, host, hours, web = parsed
    args = ["python3", os.path.join(agents_dir, "ana", "ana.py"), q, "--agents-dir", agents_dir, "--actor", actor, "--json"]
    if force_fix:
        args.append("--fix")
    if dry_run:
        args.append("--dry-run")
    if host:
        args += ["--host", host]
    if hours:
        args += ["--hours", str(hours)]
    try:
        p = runner(args, capture_output=True, text=True, timeout=220, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        return "/ana timed out after 220 s (collector or local Qwen4 was slow). Try a narrower `hours=` or name the host.", "ana timeout"
    except OSError as e:
        return f"/ana could not start: {e}", "ana error"
    try:
        r = json.loads(p.stdout or "")
        report = (r.get("report") or "").strip()
    except ValueError:
        report, r = "", {}
    if p.returncode != 0 or not report:
        detail = ((p.stderr or "") + "\n" + (p.stdout or "")).strip()[:1200]
        return f"/ana failed (exit {p.returncode}):\n```\n{detail}\n```", f"ana exit {p.returncode}"
    mode_note = ("fix executed" if r.get("execution") else
                 ("pending fix saved; read-only until /ana apply" if r.get("pending_saved") else "read-only; nothing was changed"))
    foot = f"\n\n_/ana · evidence pack {r.get('pack_chars', '?')} chars · Qwen4 {r.get('llm_seconds', '?')} s · {mode_note}._"
    return report + foot, "ana ok"


def main():
    msg = " ".join(sys.argv[1:])
    r = command(msg if msg.startswith("/") else "/ana " + msg, os.environ.get("AGENTS_DIR", "/home/agent/agents"))
    print(r[0] if r else USAGE)


if __name__ == "__main__":
    main()
