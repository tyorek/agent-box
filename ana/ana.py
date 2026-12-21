#!/usr/bin/env python3
"""/ana - root-cause analysis, conversational fix confirmation & broadened executor (0004, 0039).

Usage:
  ana.py "<question>" [--host H] [--hours N] [--actor U] [--fix] [--diagnose-only] [--dry-run] [--no-save] [--json] [--pack-only]
  ana.py --apply [--dry-run] [--actor U] [--json]
  ana.py --cancel [--actor U] [--json]
"""
import argparse, json, os, re, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import collector  # noqa: E402
import executor  # noqa: E402
LIB_DIR = os.path.join(os.path.dirname(HERE), 'lib')
if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)
try:
    import weblookup  # noqa: E402
except ImportError:
    weblookup = None

USAGE = 'Usage: /ana <symptom or failure> [host=<host>] [hours=<n>] | /ana apply | /ana fix <problem> | /ana cancel'
CONFIRM_PROMPT = ("Want me to apply this fix, or do you have another idea? "
                  "(Reply `/ana apply` to run it, or `/ana <your idea>` to adjust it.)")

_NO_FIX_RE = re.compile(
    r"\b(don'?t\s+(fix|apply|change|touch|run|execute)|do\s+not\s+(fix|apply|change|touch|run|execute)|"
    r"no\s+fix|diagnose\s+only|read[-\s]only|just\s+diagnose|only\s+diagnose|without\s+fixing)\b",
    re.I,
)
_IMPERATIVE_FIX_RE = re.compile(
    r"(?:^\s*(?:please\s+)?(?:fix|repair|resolve|remediate|apply\s+(?:the\s+)?fix|implement\s+(?:the\s+)?fix)\b|"
    r"\bplease\s+(?:fix|repair|resolve|remediate|apply)\b|"
    r"\b(?:and|then|so)\s+(?:fix|repair|resolve|remediate|apply\s+the\s+fix)\b|"
    r"\bgo\s+ahead\s+and\s+(?:fix|apply|repair|resolve|remediate)\b|"
    r"\b(?:fix|repair|resolve|remediate)\s+(?:it|this|that)\b|"
    r"\bapply\s+the\s+fix\b)",
    re.I,
)
_HYPOTHETICAL_FIX_RE = re.compile(
    r"\b(what\s+would\s+fix|how\s+(would|do|can|should)\s+(we|i|you)\s+fix|how\s+to\s+fix)\b",
    re.I,
)


def detect_fix_intent(question: str) -> bool:
    """Return True when the user gives clear plain-English imperative intent to apply a fix."""
    q = (question or "").strip()
    if not q or _NO_FIX_RE.search(q):
        return False
    if _HYPOTHETICAL_FIX_RE.search(q) and not re.search(r"\b(and\s+fix\s+it|please\s+fix|apply\s+the\s+fix)\b", q, re.I):
        return False
    return bool(_IMPERATIVE_FIX_RE.search(q))


def llm_url(env):
    return (env.get("ANA_LLM_URL") or env.get("LOCAL_LLM_URL") or "http://192.168.99.9:8080").rstrip("/")


def ask_qwen(system, user, env=None, timeout=120, max_tokens=None):
    e = env or os.environ
    mt = int(max_tokens or e.get("ANA_MAX_TOKENS") or 1600)
    body = json.dumps({
        "model": e.get("LOCAL_LLM_MODEL") or "qwen4-35b-a3b",
        "max_tokens": mt,
        "temperature": 0.2,
        **({"reasoning_effort": "low"} if e.get("ANA_THINKING") == "1" else
           {"reasoning_effort": "none", "chat_template_kwargs": {"enable_thinking": False}}),
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }).encode("utf-8")
    req = urllib.request.Request(llm_url(e) + "/v1/chat/completions", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"local Qwen4 HTTP {exc.code}: {err_body}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"local Qwen4 unreachable ({llm_url(e)}): {exc}") from None
    ch = (data.get("choices") or [{}])[0]
    txt = ((ch.get("message") or {}).get("content") or "").strip()
    if not txt:
        raise RuntimeError("local Qwen4 returned an empty response")
    return txt, data.get("usage") or {}, ch.get("finish_reason")


def has_verdict(text, finish=None):
    if finish == "length":
        return False
    clean, _ = executor.extract_plan(text or "")
    lines = [l.strip() for l in clean.splitlines() if l.strip()]
    if not lines:
        return False
    tail = "\n".join(lines[-3:])
    return re.search(r"\bverdict\b", tail, re.I) is not None


def timeout_left(t1, budget=210):
    return budget - (time.time() - t1)


def _ensure_verdict(text, finish):
    if has_verdict(text, finish):
        return text
    return (text.rstrip() +
            "\n\n**Verdict:** Report reached the output limit before completing; narrow `hours=` or the host for more detail.")


def _call_llm_with_retry(system, user, env, llm_fn=None):
    t1 = time.time()
    if llm_fn:
        out = llm_fn(system, user)
        if isinstance(out, tuple) and len(out) == 3:
            report, usage, finish = out
        else:
            report, usage, finish = out, {}, "stop"
        if finish == "length" or not has_verdict(report, finish):
            short = user + ("\n\nYour previous answer was cut off or missed the Verdict. Rewrite compactly "
                            "(under 260 words, short bullets, no tables), end with one line **Verdict:** ..., "
                            "then the fenced ana-plan JSON block.")
            out2 = llm_fn(system, short)
            if isinstance(out2, tuple) and len(out2) == 3:
                r2, usage2, finish2 = out2
            else:
                r2, usage2, finish2 = out2, {}, "stop"
            if has_verdict(r2, finish2) or finish == "length":
                report, usage, finish = r2, usage2, finish2
        return report, usage, finish, round(time.time() - t1, 1)

    report, usage, finish = ask_qwen(system, user, env)
    if (finish == "length" or not has_verdict(report, finish)) and timeout_left(t1) >= 35:
        short = user + ("\n\nYour previous answer was cut off or missed the Verdict. Rewrite compactly "
                        "(under 260 words, short bullets, no tables), end with one line **Verdict:** ..., "
                        "then the fenced ana-plan JSON block.")
        try:
            mt = max(1600, int((env or os.environ).get("ANA_MAX_TOKENS") or 1600))
            r2, usage2, finish2 = ask_qwen(system, short, env, timeout=max(30, int(timeout_left(t1))), max_tokens=mt)
            if has_verdict(r2, finish2) or finish2 != "length":
                report, usage, finish = r2, usage2, finish2
        except Exception:
            pass
    return report, usage, finish, round(time.time() - t1, 1)


def run_apply(agents_dir=None, actor="default", dry_run=False, env=None, runner=None, backup_fn=None, force_web=False, web_fetch_fn=None):
    env = env or os.environ
    agents_dir = agents_dir or env.get("AGENTS_DIR") or collector.AGENTS
    entry = executor.load_pending(agents_dir, actor, env=env)
    if not entry:
        return {"ok": False, "mode": "apply", "report": "No active pending /ana fix plan (or it expired after 30 min). Ask `/ana <problem>` first."}
    kw = {"agents_dir": agents_dir, "actor": actor, "env": env, "dry_run": dry_run}
    if runner is not None:
        kw["runner"] = runner
    if backup_fn is not None:
        kw["backup_fn"] = backup_fn
    res = executor.execute_plan(entry["plan"], **kw)
    if not dry_run:
        executor.clear_pending(agents_dir, actor)
    body = executor.format_execution_result(res)
    verdict = ("**Verdict:** " +
               (f"Dry-run validated {len(res['steps_run'])} step(s); run `/ana apply` to execute." if dry_run else
                (f"Applied fix plan ({res['message']})." if res["ok"] else f"Fix stopped on error ({res['message']}); check rollback steps above.")))
    return {"ok": res["ok"], "mode": "apply", "dry_run": dry_run, "execution": res, "report": body + "\n\n" + verdict}


def run_cancel(agents_dir=None, actor="default", env=None):
    env = env or os.environ
    agents_dir = agents_dir or env.get("AGENTS_DIR") or collector.AGENTS
    cleared = executor.clear_pending(agents_dir, actor)
    msg = "Pending /ana fix plan cancelled." if cleared else "No active pending /ana fix plan to cancel."
    return {"ok": True, "mode": "cancel", "cleared": cleared, "report": msg}


def run(query, host=None, hours=24, agents_dir=None, env=None, llm_fn=None, pack_only=False,
        actor="default", force_fix=False, diagnose_only=False, dry_run=False, save_plan=True,
        runner=None, backup_fn=None, force_web=False, web_fetch_fn=None):
    env = env or os.environ
    agents_dir = agents_dir or env.get("AGENTS_DIR") or collector.AGENTS
    t0 = time.time()
    pack = collector.collect(query, host, hours, agents_dir)
    if not pack_only and weblookup and weblookup.should_lookup(query, pack, force=force_web):
        web_blk = weblookup.lookup(query, max_chars=1500, timeout=9, fetch_fn=web_fetch_fn)
        if web_blk:
            pack = pack + "\n\n" + web_blk
    t_pack = time.time() - t0
    if pack_only:
        return {"pack": pack, "pack_chars": len(pack), "pack_seconds": round(t_pack, 2)}
    system = open(os.path.join(HERE, "AGENTS.md"), encoding="utf-8").read()
    prev = executor.load_pending(agents_dir, actor, env=env) if save_plan else None
    prev_ctx = ""
    if prev:
        prev_ctx = (f"\n<previous_pending_plan>\nOriginal question: {prev.get('question', '')}\n"
                    f"Previous plan summary: {prev.get('summary', '')}\n"
                    f"Previous steps: {json.dumps((prev.get('plan') or {}).get('steps', []))[:800]}\n"
                    "the admin is following up with an idea or adjustment; revise the diagnosis/plan accordingly.\n"
                    "</previous_pending_plan>\n")
    fix_mode = bool(force_fix or (not diagnose_only and detect_fix_intent(query)))
    mode_hint = ("Mode: FIX (your ana-plan JSON steps will be executed right away after safety checks; use [] if no failure)."
                 if fix_mode else
                 "Mode: DIAGNOSE + PROPOSE (read-only; include executable steps in ana-plan if a real failure exists, or [] if none).")
    user = f"Question from the admin: {query}\n{mode_hint}{prev_ctx}\n<evidence_pack>\n{pack}\n</evidence_pack>"
    raw_report, usage, finish, llm_s = _call_llm_with_retry(system, user, env, llm_fn=llm_fn)
    clean_report, plan = executor.extract_plan(raw_report)
    clean_report = _ensure_verdict(clean_report, finish)
    has_steps = bool(isinstance(plan, dict) and isinstance(plan.get("steps"), list) and plan["steps"])

    exec_res = None
    pending_saved = False
    final_report = clean_report
    if fix_mode:
        if has_steps:
            kw = {"agents_dir": agents_dir, "actor": actor, "env": env, "dry_run": dry_run}
            if runner is not None:
                kw["runner"] = runner
            if backup_fn is not None:
                kw["backup_fn"] = backup_fn
            exec_res = executor.execute_plan(plan, **kw)
            if not dry_run:
                executor.clear_pending(agents_dir, actor)
            exec_md = executor.format_execution_result(exec_res)
            final_verdict = ("**Verdict:** " +
                             (f"Dry-run validated {len(exec_res['steps_run'])} step(s)." if dry_run else
                              (f"Fix applied ({exec_res['message']})." if exec_res["ok"] else f"Fix stopped on error ({exec_res['message']}).")))
            final_report = clean_report + "\n\n" + exec_md + "\n\n" + final_verdict
        else:
            final_report = clean_report + "\n\n_Fix mode requested, but no executable fix steps were needed (`steps: []`)._"
    elif save_plan and has_steps:
        pending_saved = executor.save_pending(agents_dir, actor, plan, question=query, env=env)
        if pending_saved:
            final_report = clean_report + "\n\n" + CONFIRM_PROMPT

    return {
        "query": query, "host": host, "hours": hours, "mode": "fix" if fix_mode else "diagnose",
        "report": final_report, "plan": plan, "pending_saved": pending_saved, "execution": exec_res,
        "pack": pack, "pack_chars": len(pack), "pack_seconds": round(t_pack, 2),
        "llm_seconds": llm_s, "seconds": round(time.time() - t0, 1),
        "usage": usage, "finish_reason": finish,
    }


def main():
    ap = argparse.ArgumentParser(description="/ana root-cause analysis, fix confirmation and executor")
    ap.add_argument("query", nargs="*")
    ap.add_argument("--host")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--agents-dir")
    ap.add_argument("--actor", default="cli")
    ap.add_argument("--fix", action="store_true")
    ap.add_argument("--diagnose-only", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--web", action="store_true")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--cancel", action="store_true")
    ap.add_argument("--pack-only", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.apply:
        res = run_apply(a.agents_dir, actor=a.actor, dry_run=a.dry_run)
        print(json.dumps(res, indent=2) if a.json else res["report"])
        return 0 if res.get("ok") else 1
    if a.cancel:
        res = run_cancel(a.agents_dir, actor=a.actor)
        print(json.dumps(res, indent=2) if a.json else res["report"])
        return 0
    q = " ".join(a.query).strip()
    if not q:
        print(USAGE); return 2
    try:
        res = run(q, a.host, a.hours, a.agents_dir, pack_only=a.pack_only, actor=a.actor,
                  force_fix=a.fix, diagnose_only=a.diagnose_only, dry_run=a.dry_run,
                  save_plan=not a.no_save, force_web=a.web)
    except Exception as exc:
        if a.json:
            print(json.dumps({"error": str(exc)}))
        else:
            print(f"/ana error: {exc}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(res, indent=2))
    elif a.pack_only:
        print(res["pack"])
    else:
        print(res["report"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
