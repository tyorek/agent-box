"""/isaac in the supervisor chat (lab-automation-plan 0008, 0034, 0038).

Supports both:
- Conversational mode (0038): `/isaac <plain English question>` gathers active attack stories,
  acks, recent high/critical findings, change-window rows, recent chat turns, and (if two IPs
  are mentioned) deterministic `isaac.py` output, asks the local LLM (Qwen4-35B-A3B on :8080)
  for a plain-English verdict, and auto-acknowledges any verified story ID judged related to
  us or our maintenance via `agentlib.ack_set("attack-stories", id, "handled", ...)`.
- Strict forms (0034): `/isaac SRC DST [time=] [port=] [ack=AGENT:ALARM_ID]` and
  `/isaac backup DEVICE [run=BACKUP_ID]`, handled by code alone with validated argv.
"""
import csv, datetime as dt, ipaddress, json, os, re, subprocess, sys, tempfile, urllib.error, urllib.request

CMD = re.compile(r"^\s*/isaac\b(.*)$", re.I | re.S)
USAGE = ("Cybersecurity governance & defense. Ask in plain English: `/isaac is this us or related to our maintenance?` "
         "Or use strict forms: `/isaac SRC DST [time=ISO] [port=N] [ack=AGENT:ALARM_ID]` "
         "or `/isaac backup DEVICE [run=BACKUP_ID]`.")
BACKUP_USAGE = "Use `/isaac backup DEVICE [run=BACKUP_ID]`, e.g. `/isaac backup rb5009`."
DEVICE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RUNID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
ALARM = re.compile(r"^[A-Za-z0-9_.:|*@/-]{1,120}$")
MEANING = {0: "Ours", 2: "Not ours", 1: "Can't tell"}

IP_TOKEN_RE = re.compile(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{2,38})\b")
ACTION_FENCE_RE = re.compile(r"\s*```(?:isaac-action|json)\s*(\{.*?\})\s*```\s*$", re.S | re.I)
ISAAC_APPLY_WORDS = re.compile(r"^(apply|yes|do\s+it|fix\s+it|apply\s+the\s+fix|apply\s+fix)$", re.I)
ISAAC_CONFIRM_PROMPT = ("Want me to apply this fix, or do you have another idea? ""(Reply `/isaac apply` to run it, or `/isaac <your idea>` to adjust it.)")
COMPLIANCE_RE = re.compile(r"\b(non[-\s]?compliant|compliance|vulnerab|cve-|patch|harden|drift|remediat|correct|fix)\b", re.I)

CONVERSE_SYSTEM = """You are Isaac, the admin's direct, plain-English homelab cybersecurity governance and defense analyst.
Your scope is CS governance: alert, attack-story and IP-pair attribution (ours, our maintenance, not ours), declared
maintenance vs unauthorized change, HCMS backup integrity and tampering, security-file drift governance, detection
rules, and policy compliance. If the admin asks why a service, job, or host failed and how to fix it (operational
root-cause analysis or remediation), say that belongs to /ana and give only the governance angle, if any.
Answer the admin's question using ONLY the grounded context below (attack stories, acks, high/critical findings, change-window rows, recent chat turns, and any IP-pair check).
Rules:
- Be concise, technical, and direct (dense prose, no lecturing, no fluff).
- Give a clear verdict: ours, our maintenance, not ours, or can't tell.
- Cite exact 10-char hex attack-story ID(s) and concrete evidence (change-window row, hosts, IPs, timing). If a change window or recent activity explains it, say why; if nothing explains it, say so plainly.
- Never invent a story ID, IP, or change-window entry not in the input.
- At the very end of your reply, output ONE fenced block in this exact format (it will be stripped before showing the reply):
```isaac-action
{"story_ids": ["<10-char hex id>"], "related": true, "reason": "<short ack note>"}
```
Set "related": true ONLY when the attack story (or stories) in question is genuinely ours or caused by our declared/recent maintenance. Otherwise set "related": false and "story_ids": []. Never include a story ID that is not present in the context.
- When the admin asks about a device showing non-compliant, hardening/policy drift, or a potential vulnerability/CVE: explain in plain English what the compliance gap or vulnerability is (grounded in the context and any [web] lookup snippets, or say clearly if no finding exists yet) and how to fix it (or say plainly if no fix/patch is available yet). When concrete executable remediation steps exist, ALSO append a fenced `ana-plan` JSON block after `isaac-action`:
```ana-plan
{"summary": "short remediation summary", "steps": [{"host": "<host>", "transport": "allowlist|local|hcms|mikrotik|ssh", "command": "<cmd>", "verify": "<check>", "rollback": "<undo>", "backup_device": "<dev or empty>"}]}
```
Use `"steps": []` (or omit `ana-plan`) if no fix is needed or no patch/fix is available yet."""


def _is_ip(tok):
    try:
        ipaddress.ip_address(tok)
        return True
    except ValueError:
        return False


def _looks_like_strict_pair(toks):
    """True when tokens look like the strict `/isaac SRC DST [...]` form (or a typo of it)."""
    if not toks:
        return False
    if _is_ip(toks[0]):
        return len(toks) == 2 or (len(toks) >= 2 and _is_ip(toks[1]))
    return False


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


def _read_stories(agents_dir):
    """Return dict of story_id -> latest story record from attack-stories/stories.jsonl."""
    path = os.path.join(agents_dir, "attack-stories", "stories.jsonl")
    by_id = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                sid = rec.get("id")
                if sid:
                    by_id[str(sid)] = rec
    except OSError:
        pass
    return by_id


def _read_acks(agents_dir):
    path = os.path.join(agents_dir, "state", "acks.json")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _read_findings(agents_dir, limit=8):
    path = os.path.join(agents_dir, "anomaly-engine", "findings.jsonl")
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-250:]
        for line in lines:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if str(rec.get("severity", "")).lower() in ("high", "critical"):
                out.append({
                    "time": rec.get("time") or rec.get("at") or rec.get("ts"),
                    "severity": rec.get("severity"),
                    "actor": rec.get("actor") or rec.get("src"),
                    "dst": rec.get("dst") or rec.get("target"),
                    "kind": rec.get("kind") or rec.get("rule") or rec.get("title"),
                    "summary": str(rec.get("summary") or rec.get("detail") or "")[:120],
                })
    except OSError:
        pass
    return out[-limit:]


def _read_change_window(agents_dir, env=None, limit=12):
    win = (env or {}).get("ISAAC_CHANGE_WINDOW") or os.environ.get("ISAAC_CHANGE_WINDOW") or os.path.join(agents_dir, "state", "change-window.tsv")
    rows = []
    try:
        with open(win, encoding="utf-8", errors="replace", newline="") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                if r.get("start") or r.get("hosts"):
                    rows.append(f"{r.get('start', '')}..{r.get('end', '')} | {(r.get('hosts') or '')[:50]} | {(r.get('what') or '')[:90]}")
    except OSError:
        pass
    return rows[-limit:]


def _extract_ips(text):
    seen, out = set(), []
    for tok in IP_TOKEN_RE.findall(text or ""):
        try:
            ip = str(ipaddress.ip_address(tok))
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _compact_story(st, ack_rec):
    tl = []
    for ev in (st.get("timeline") or [])[-2:]:
        if isinstance(ev, dict):
            d = {k: ev[k] for k in ("time_cst", "rule", "src", "dst", "detail", "summary") if ev.get(k)}
            tl.append({k: (v[:100] if isinstance(v, str) else v) for k, v in d.items()})
        else:
            tl.append(str(ev)[:100])
    out = {
        "id": st.get("id"),
        "severity": st.get("severity"),
        "ack": ack_rec.get("status") if ack_rec else "unacked",
        "span": st.get("span"),
        "events": st.get("events"),
        "blocked": st.get("all_blocked"),
        "entities": (st.get("entities") or [])[:4],
        "rules": (st.get("rules") or [])[:3],
    }
    if ack_rec and ack_rec.get("note"):
        out["ack_note"] = ack_rec["note"][:80]
    known = set(str(x) for x in out["rules"])
    tl = [e for e in tl if not (isinstance(e, dict) and set(e) <= {"rule", "src"} and str(e.get("rule")) in known)]
    if tl:
        out["timeline"] = tl
    return out


def _get_executor(agents_dir):
    for d in (os.path.join(agents_dir, "ana"), os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "ana")):
        if os.path.isdir(d) and d not in sys.path:
            sys.path.insert(0, d)
    import executor  # noqa: E402
    return executor


def _get_weblookup(agents_dir):
    for d in (os.path.join(agents_dir, "lib"), os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib")):
        if os.path.isdir(d) and d not in sys.path:
            sys.path.insert(0, d)
    try:
        import weblookup  # noqa: E402
        return weblookup
    except ImportError:
        return None


def _read_cs_reports(agents_dir, question, limit=6):
    import glob
    q_words = [w.lower() for w in re.findall(r"[A-Za-z0-9._-]{3,}", question or "") if len(w) >= 3]
    dirs = ("wazuh-triage", "mikrotik-audit", "hcms-linux-audit", "hcms-dc-audit", "hcms-dns-audit")
    hits = []
    for d in dirs:
        paths = sorted(glob.glob(os.path.join(agents_dir, d, "reports", "*.md")), key=os.path.getmtime, reverse=True)[:2]
        for path in paths:
            rel = os.path.relpath(path, agents_dir)
            try:
                lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for ln in lines:
                ll = ln.strip()
                if not ll:
                    continue
                low = ll.lower()
                sc = sum(2 for w in q_words if w in low) + (1 if COMPLIANCE_RE.search(ll) else 0)
                if sc >= 2:
                    hits.append((sc, f"[{rel}] {ll[:180]}"))
    hits.sort(key=lambda x: -x[0])
    seen, out = set(), []
    for _, item in hits:
        if item not in seen:
            seen.add(item)
            out.append(item)
        if len(out) >= limit:
            break
    return out


def _gather_context(question, history, agents_dir, env, runner):
    stories_by_id = _read_stories(agents_dir)
    acks = _read_acks(agents_dir)
    ordered = sorted(stories_by_id.values(), key=lambda s: str(s.get("updated") or s.get("last") or ""), reverse=True)
    open_stories, handled_stories = [], []
    for st in ordered:
        ak = acks.get(f"attack-stories:{st.get('id')}")
        compact = _compact_story(st, ak)
        if ak and ak.get("status") == "handled":
            handled_stories.append(compact)
        else:
            open_stories.append(compact)
    # Keep up to 8 open stories + 2 most recent handled stories (10 max) so the prompt stays ~2K tokens (0038 fix)
    selected = open_stories[:8] + handled_stories[:2]

    pair_check = None
    ips = _extract_ips(question)
    if len(ips) >= 2:
        try:
            p = runner(
                ["python3", os.path.join(agents_dir, "isaac", "isaac.py"), ips[0], ips[1], "--json", "--context"],
                capture_output=True, text=True, timeout=45, stdin=subprocess.DEVNULL, env=env,
            )
            lines = (p.stdout or "").strip().splitlines()
            if lines:
                pair_check = json.loads(lines[-1])
        except Exception:
            pair_check = None

    recent_chat = []
    for u, a in (history or [])[-3:]:
        recent_chat.append({"user": str(u)[:250], "assistant": str(a)[:350]})

    ctx = {
        "now": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "attack_stories": selected,
        "high_critical_findings": _read_findings(agents_dir),
        "change_window_recent": _read_change_window(agents_dir, env),
        "recent_chat": recent_chat,
    }
    if pair_check is not None:
        ctx["ip_pair_check"] = pair_check
    cs_reps = _read_cs_reports(agents_dir, question)
    if cs_reps:
        ctx["compliance_and_vuln_reports"] = cs_reps
    return ctx, set(stories_by_id.keys())


def _call_qwen(system, user_prompt, env=None, timeout=120):
    e = env or os.environ
    url = (e.get("LOCAL_LLM_URL") or os.environ.get("LOCAL_LLM_URL") or "http://192.168.99.9:8080").rstrip("/")
    model = e.get("LOCAL_LLM_MODEL") or os.environ.get("LOCAL_LLM_MODEL") or "qwen4-35b-a3b"
    body = json.dumps({
        "model": model,
        "max_tokens": 4096,
        "temperature": 0.2,
        "reasoning_effort": "low",
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user_prompt},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        url + "/v1/chat/completions", data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    choice = (data.get("choices") or [{}])[0]
    text = ((choice.get("message") or {}).get("content") or "").strip()
    if not text:
        raise RuntimeError("empty answer from local LLM")
    return text


def _split_action(raw_text):
    """Extract and strip trailing ```isaac-action ... ``` (or ```json ... ```) JSON block."""
    m = ACTION_FENCE_RE.search(raw_text or "")
    if not m:
        return (raw_text or "").strip(), None
    clean = (raw_text[: m.start()]).strip()
    try:
        action = json.loads(m.group(1))
        if not isinstance(action, dict):
            action = None
    except ValueError:
        action = None
    return clean, action


def _ack_story(agents_dir, sid, reason):
    """Record ack via agentlib.ack_set (which also runs on_ack / after_ack.py)."""
    lib_dir = os.path.join(agents_dir, "lib")
    if lib_dir not in sys.path:
        sys.path.insert(0, lib_dir)
    import agentlib  # noqa: E402
    old = os.environ.get("AGENTS_DIR")
    os.environ["AGENTS_DIR"] = agents_dir
    try:
        existing = agentlib.ack_for("attack-stories", sid)
        if existing and existing.get("status") == "handled":
            return "already_handled"
        agentlib.ack_set("attack-stories", sid, "handled", f"isaac: {reason}" if reason else "isaac: related to our activity", by="isaac")
        return "acked"
    finally:
        if old is None:
            os.environ.pop("AGENTS_DIR", None)
        else:
            os.environ["AGENTS_DIR"] = old


def converse(question, history, agents_dir, env=None, runner=subprocess.run, llm_fn=None, actor="supervisor", web_fetch_fn=None):
    """Conversational /isaac (0038): gather context, ask Qwen4, auto-ack verified related stories."""
    ctx, valid_ids = _gather_context(question, history, agents_dir, env, runner)
    ex = _get_executor(agents_dir)
    wl = _get_weblookup(agents_dir)
    if wl and wl.should_lookup(question, json.dumps(ctx.get("compliance_and_vuln_reports") or [])):
        web_blk = wl.lookup(question, max_chars=1500, timeout=9, fetch_fn=web_fetch_fn)
        if web_blk:
            ctx["web_lookup"] = web_blk
    prev = ex.load_pending(agents_dir, f"isaac:{actor}", env=env)
    prev_ctx = ""
    if prev:
        prev_ctx = ("\n<previous_pending_plan>\nOriginal question: " + str(prev.get("question", "")) + "\nPrevious plan summary: " + str(prev.get("summary", "")) + "\nthe admin is following up with an idea; revise the recommendation/plan accordingly.\n</previous_pending_plan>\n")
    user_prompt = f"Question from the admin: {question.strip()}{prev_ctx}\n\n<context>\n{json.dumps(ctx, separators=(',', ':'), ensure_ascii=False)}\n</context>"
    call = llm_fn or (lambda s, u: _call_qwen(s, u, env=env))
    try:
        raw = call(CONVERSE_SYSTEM, user_prompt)
    except Exception as e:
        return (f"Isaac could not reach the local LLM ({type(e).__name__}: {str(e)[:160]}). "
                "Try again, or use strict `/isaac SRC DST`."), "isaac converse error"

    tmp, plan = ex.extract_plan(raw)
    reply, action = _split_action(tmp)
    if plan is None:
        reply, plan = ex.extract_plan(reply)
    if not reply:
        reply = raw.strip()

    acked_ids, already_ids, skipped_ids = [], [], []
    if isinstance(action, dict) and action.get("related") is True:
        cand = []
        if isinstance(action.get("story_ids"), list):
            cand.extend(str(x).strip() for x in action["story_ids"] if x)
        if action.get("story_id"):
            s = str(action["story_id"]).strip()
            if s and s not in cand:
                cand.append(s)
        reason = str(action.get("reason") or "related to our maintenance/activity").strip()[:300]
        for sid in cand:
            if sid not in valid_ids:
                skipped_ids.append(sid)
                continue
            try:
                st = _ack_story(agents_dir, sid, reason)
                if st == "acked":
                    acked_ids.append((sid, reason))
                elif st == "already_handled":
                    already_ids.append(sid)
            except Exception as e:
                reply += f"\n\n_Could not record ack for `attack-stories:{sid}`: {e}_"

    notes = []
    for sid, reason in acked_ids:
        notes.append(f"Acknowledged `attack-stories:{sid}` as handled ({reason}).")
    for sid in already_ids:
        notes.append(f"`attack-stories:{sid}` was already marked handled.")
    if notes:
        reply = reply + "\n\n" + " ".join(notes)

    log_bits = ["isaac converse"]
    if acked_ids:
        log_bits.append("acked=" + ",".join(s for s, _ in acked_ids))
    if skipped_ids:
        log_bits.append("unverified=" + ",".join(skipped_ids))
    if isinstance(plan, dict) and isinstance(plan.get("steps"), list) and plan["steps"]:
        if ex.save_pending(agents_dir, f"isaac:{actor}", plan, question=question, env=env):
            reply = reply + "\n\n" + ISAAC_CONFIRM_PROMPT
            log_bits.append("pending=saved")
    return reply, " ".join(log_bits)


def _apply_pending(agents_dir, actor, dry_run, env, runner):
    ex = _get_executor(agents_dir)
    key = f"isaac:{actor}"
    entry = ex.load_pending(agents_dir, key, env=env)
    if not entry:
        return "No active pending /isaac fix plan (or it expired after 30 min). Ask `/isaac <question>` first.", "isaac apply none"
    res = ex.execute_plan(entry["plan"], agents_dir=agents_dir, actor=key, env=env, dry_run=dry_run, runner=runner)
    if not dry_run:
        ex.clear_pending(agents_dir, key)
    body = ex.format_execution_result(res)
    verdict = ("**Verdict:** " +
               (f"Dry-run validated {len(res['steps_run'])} step(s); run `/isaac apply` to execute." if dry_run else
                (f"Applied /isaac fix plan ({res['message']})." if res["ok"] else f"Fix stopped on error ({res['message']}); check rollback steps above.")))
    return body + "\n\n" + verdict, ("isaac apply ok" if res["ok"] else "isaac apply err")


def _cancel_pending(agents_dir, actor):
    ex = _get_executor(agents_dir)
    cleared = ex.clear_pending(agents_dir, f"isaac:{actor}")
    return ("Pending /isaac fix plan cancelled." if cleared else "No active pending /isaac fix plan to cancel."), "isaac cancel"


def command(message, agents_dir, env=None, runner=subprocess.run, history=None, llm_fn=None, actor="supervisor", web_fetch_fn=None):
    """None if message isn't /isaac; else (reply, log_line)."""
    m = CMD.match(message or "")
    if not m:
        return None
    raw_rest = m.group(1).strip()
    if not raw_rest:
        return USAGE, "isaac usage"
    rest = raw_rest.split()
    if rest[0].lower() == "backup":
        return backup_command(rest[1:], agents_dir, env, runner)
    if rest[0].lower() == "cancel" and len(rest) == 1:
        return _cancel_pending(agents_dir, actor)
    non_flag = [t for t in rest if t != "--dry-run"]
    if non_flag and ISAAC_APPLY_WORDS.fullmatch(" ".join(non_flag)):
        return _apply_pending(agents_dir, actor, "--dry-run" in rest, env, runner)
    if not _looks_like_strict_pair(rest):
        return converse(raw_rest, history, agents_dir, env=env, runner=runner, llm_fn=llm_fn, actor=actor, web_fetch_fn=web_fetch_fn)
    args, err = parse(raw_rest, agent_names(agents_dir))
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
    """Local LLM first (llm-report, facts checked); if it can't answer, Grok writes it. Never fatal."""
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
    return text or "_No model assessment this time (Local LLM and Grok both failed or timed out); the steps above come from code._"
