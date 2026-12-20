"""/isaac in the supervisor chat (lab-automation-plan 0008 decision 11, 0034).

Handled by code alone, like an approval command: no model, no tokens. `/isaac backup` here is read-only; the
HCMS /isaac button (0035) is the one place isaac approves a baseline (isaac/backup.py --approve, by code). Arguments are validated and
passed as argv (never a shell). It runs isaac.py with --context and --propose (rule text only, nothing
deployed) and, when the message names an alarm (ack=AGENT:ALARM_ID), --ack, which isaac.py itself
honours only for an exact declared-maintenance match (0008 decision 17). The reply lists next steps.
"""
import datetime as dt, ipaddress, json, os, re, subprocess, tempfile

CMD = re.compile(r"^\s*/isaac\b(.*)$", re.I | re.S)
USAGE = ("Use `/isaac SRC DST` with two IP addresses, optionally `time=2026-12-18T20:27:00-06:00`, "
         "`port=443` and `ack=AGENT:ALARM_ID` (acknowledges only an exact declared-maintenance match). "
         "Example: `/isaac 192.168.20.7 192.168.5.12 port=1514 ack=attack-stories:story-12`.")
BACKUP_USAGE = "Use `/isaac backup DEVICE [run=BACKUP_ID]`, e.g. `/isaac backup rb5009`."
DEVICE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RUNID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
ALARM = re.compile(r"^[A-Za-z0-9_.:|*@/-]{1,120}$")
MEANING = {0: "Ours", 2: "Not ours", 1: "Can't tell"}


def parse(rest, agents=None):
    toks = rest.replace("--time", "time=").replace("--port", "port=").replace("= ", "=").split()
    ips, opts = [], {}
    for t in toks:
        k, eq, v = t.partition("=")
        if eq and k.lower() in ("time", "port", "ack") and v:
            opts[k.lower()] = v
        elif not eq:
            ips.append(t)
        else:
            return None, f"Unknown option `{t}`. " + USAGE
    if len(ips) != 2:
        return None, USAGE
    try:
        src, dst = (str(ipaddress.ip_address(x)) for x in ips)
    except ValueError as e:
        return None, f"Not an IP address: {e}. " + USAGE
    args = [src, dst]
    if "time" in opts:
        try:
            dt.datetime.fromisoformat(opts["time"])
        except ValueError:
            return None, "time= must be ISO 8601, e.g. 2026-12-18T20:27:00-06:00."
        args += ["--time", opts["time"]]
    if "port" in opts:
        if not (opts["port"].isdigit() and 0 < int(opts["port"]) < 65536):
            return None, "port= must be 1-65535."
        args += ["--port", opts["port"]]
    if "ack" in opts:
        ag, _, alarm = opts["ack"].partition(":")
        if agents is not None and ag not in agents:
            return None, "ack= agent must be one of: " + ", ".join(sorted(agents)) + "."
        if not alarm or not ALARM.match(alarm):
            return None, "ack= needs AGENT:ALARM_ID, e.g. ack=wazuh-triage:5763|host1."
        args += ["--ack", ag, alarm]
    return args, None


def agent_names(agents_dir):
    try:
        a = json.load(open(os.path.join(agents_dir, "agents.json")))["agents"]
        return set(a if isinstance(a, dict) else [x["name"] for x in a])
    except Exception:
        return None


def steps(r, ack_asked):
    """Next steps as plain lines, from the verdict alone."""
    v, out = r["verdict"], []
    if r.get("kind") == "backup":
        if v == "Not ours":
            out.append("The stored backup fails its own integrity checks. Do not restore from it; compare with the previous "
                       "backup, check who touched the HCMS store, and re-run the backup after you know why.")
        elif v == "Ours":
            out.append("Intact and explained. This chat command only reports. To approve the baseline, press /isaac on that "
                       "backup in HCMS (it scans again and approves it by code when intact; 0035), or approve it here or in HCMS yourself.")
        else:
            out.append("Nothing explains this change yet. If it was you, add a change-window line naming the device; "
                       "otherwise look at what the diff changed in HCMS before approving anything.")
        iv = r.get("integrity") or {}
        if "unavailable" in iv:
            out.append("The integrity check did not run, so intact is unconfirmed: fix the HCMS ssh link and ask again.")
        return out
    if v == "Ours":
        if r.get("acked"):
            out.append("Acknowledged as handled (exact declared maintenance); the agents read it on their next run.")
        elif r.get("auto_ack"):
            out.append("This is exact declared maintenance. To acknowledge the alarm, resend with `ack=AGENT:ALARM_ID`.")
        else:
            out.append("Explained, but not by an exact declared-maintenance match, so isaac won't auto-acknowledge it. "
                       "If you agree, tell me to mark the alarm handled and I'll record it.")
    elif v == "Not ours":
        if r.get("proposal"):
            rl = r.get("rules") or {}
            st = "; ".join(f"{k}: {v.get('status')}" for k, v in rl.items()) or "not checked"
            out.append(f"Rule proposals (alert-only Suricata and Wazuh) were written to {r['proposal']}. Checks: {st}. "
                       "Only an alert-only Wazuh rule that passed wazuh-logtest deploys by itself; a Suricata rule or any drop "
                       "or block rule needs your approval.")
        out.append("Treat the alarm as real: keep it open, and review what the address reached.")
    else:
        out.append("No evidence either way. Pin the alarm with `time=` and `port=` and resend, or, if it was you, "
                   "add a change-window line and acknowledge it.")
    npm = r.get("npm") or {}
    if npm.get("ok_responses"):
        out.append(f"NPM answered this address with {npm['ok_responses']} successful (2xx) responses, first at "
                   f"{(npm.get('first') or {}).get('t')} on {(npm.get('first') or {}).get('path', '')[:60]}: review those requests.")
    if ack_asked and not r.get("acked") and v != "Ours":
        out.append("Not acknowledged: only an exact declared-maintenance match is auto-acknowledged.")
    return out


def command(message, agents_dir, env=None, runner=subprocess.run):
    """None if message isn't /isaac; else (reply, log_line)."""
    m = CMD.match(message or "")
    if not m:
        return None
    rest = m.group(1).split()
    if rest and rest[0].lower() == "backup":
        return backup_command(rest[1:], agents_dir, env, runner)
    args, err = parse(m.group(1), agent_names(agents_dir))
    if err:
        return err, "isaac usage"
    pdir = os.path.join(agents_dir, "isaac", "proposals")
    try:
        p = runner(["python3", os.path.join(agents_dir, "isaac", "isaac.py"), *args, "--json", "--context",
                    "--propose", pdir], capture_output=True, text=True, timeout=75, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        return "isaac timed out after 75 s (the GeoIP or NPM lookup was slow). Try again.", "isaac timeout"
    try:
        r = json.loads((p.stdout or "").strip().splitlines()[-1])
    except Exception:
        return (f"isaac failed (exit {p.returncode}):\n```\n{((p.stdout or '') + (p.stderr or '')).strip()[:2000]}\n```",
                f"isaac exit {p.returncode}")
    lines = [f"**{r['verdict']}**: {r['src']} -> {r['dst']}{(':' + str(r['port'])) if r.get('port') else ''} "
             f"({r['kind']}) at {r['time']}", ""] + [f"- {e}" for e in r["evidence"]]
    for k in ("geo", "npm"):
        if k in r:
            lines.append(f"- {k}: {json.dumps(r[k])[:400]}")
    nxt = steps(r, "--ack" in args)
    lines += ["", "**Next steps (from code)**"] + [f"- {x}" for x in nxt]
    lines += ["", assess(r, nxt, agents_dir, env, runner)]
    return "\n".join(lines), f"isaac {r['verdict']} {r['src']} {r['dst']}" + (" acked" if r.get("acked") else "")


def backup_command(toks, agents_dir, env, runner):
    dev, run = (toks[0] if toks else ""), None
    for t in toks[1:]:
        k, eq, v = t.partition("=")
        if eq and k.lower() in ("run", "backup") and v:
            run = v
        else:
            return f"Unknown option `{t}`. " + BACKUP_USAGE, "isaac usage"
    if not DEVICE.match(dev) or (run and not RUNID.match(run)):
        return BACKUP_USAGE, "isaac usage"
    args = [dev] + (["--backup", run] if run else [])
    p = None
    try:
        p = runner(["python3", os.path.join(agents_dir, "isaac", "backup.py"), *args, "--json"], capture_output=True,
                   text=True, timeout=120, stdin=subprocess.DEVNULL, env=env)
        r = json.loads((p.stdout or "").strip().splitlines()[-1])
    except subprocess.TimeoutExpired:
        return "isaac backup timed out after 120 s. Try again.", "isaac timeout"
    except Exception:
        return f"isaac backup failed:\n```\n{(((p.stdout or '') + (p.stderr or '')).strip()[:1500]) if p else ''}\n```", "isaac backup failed"
    iv = r.get("integrity") or {}
    lines = [f"**{r['verdict']}**: backup of {r['device']} ({r.get('backup_id') or 'latest'}) at {r['time']}", ""]
    lines += [f"- {e}" for e in r["evidence"]]
    if "unavailable" not in iv and iv:
        lines.append("- integrity: " + json.dumps({k: iv.get(k) for k in ("hash_ok", "archive_readable", "files_expected", "files_found", "missing", "unexpected", "notes")})[:500])
    nxt = steps(r, False)
    lines += ["", "**Next steps (from code)**"] + [f"- {x}" for x in nxt]
    lines += ["", assess(r, nxt, agents_dir, env, runner)]
    return "\n".join(lines), f"isaac backup {r['verdict']} {r['device']}"


def assess(r, nxt, agents_dir, env, runner):
    """Gemma first (llm-report, facts checked); if it can't answer, Grok writes it. Never fatal."""
    prop = ""
    if r.get("proposal"):
        try:
            prop = open(r["proposal"], errors="replace").read()[:3000]
        except OSError:
            pass
    ev = dict(r, next_steps=nxt, proposal_text=prop)
    d = tempfile.mkdtemp(prefix="isaac-chat-")
    inp, out = os.path.join(d, "evidence.json"), os.path.join(d, "assessment.md")
    with open(inp, "w") as f:
        json.dump(ev, f, indent=1)
    cmd = [os.path.join(agents_dir, "bin", "llm-report"), "--input", inp, "--report", out, "--check-facts",
           "--no-escalate-on-flag", "--backup-rotate", "--task", "Assess this one isaac verdict per AGENTS.md."]
    try:
        rc = runner(cmd, cwd=os.path.join(agents_dir, "isaac"), env=env, capture_output=True, text=True,
                    timeout=300, stdin=subprocess.DEVNULL).returncode
        text = open(out, errors="replace").read().strip() if rc == 0 and os.path.exists(out) else ""
    except (subprocess.TimeoutExpired, OSError):
        text = ""
    return text or "_No model assessment this time (Gemma and Grok both failed or timed out); the steps above come from code._"
