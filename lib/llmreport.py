"""llmreport (lib/llmreport.py, run as bin/llm-report) -- write an agent report with the local model, escalating to Grok.

The code lives here so other agents can import it (osint-digest uses load_settings and
call_local); bin/llm-report is the command. Called from
each agent's run.sh in place of the old outside-model CLI line, from inside the agent's
own folder (so ./AGENTS.md is that agent's instructions):

    llm-report --input /tmp/alerts.json --report reports/x.md \
               --task "Triage the alerts per AGENTS.md." \
               --ok-verdict "Nothing actionable"

What it does:
  1. Sends AGENTS.md, with its @imports expanded (agentlib.load_prompt), as the system prompt, and the input file (inline) to the
     local model on the LLM container, Anthropic Messages API, thinking off
     unless --think N gives it a thinking-token budget.
  2. Reads the report's verdict line (the first line that isn't a heading).
     If it contains one of the --ok-verdict phrases, the local report is final.
  3. Otherwise -- the verdict flags something, or the local call failed, or the
     input is too big for the model's context -- it calls
     Grok (the xAI API when XAI_API_KEY is set, else the signed-in Grok Build CLI) so Grok writes
     the report instead. A flagged local draft is kept in reports/.local/ for comparison; if Grok
     fails too, that draft becomes the report so the run still produces something.
     Grok is the only outside model.
  --no-escalate-on-flag: only escalate on failure (used by daily-digest, whose
  flags come from fixed thresholds, not judgment).
  --check-facts: before a local report is accepted, lib/factcheck.py confirms every IP, story id,
  technique, tactic name, clock time, level, severity and rule number it states is in the input.
  A draft that fails gets one corrective retry; if that fails too it is never delivered: it is kept
  in reports/.local/ and the run escalates to Grok, or with LLM_MODE=local writes no report (exit 1),
  so the caller can fall back to facts from code.

Settings, from the environment or /home/agent/.config/agent.env (only these
keys are read from that file):
  LLM_MODE                  auto (default) | local (never call Grok) |
                            grok (skip the local model). claude is rejected: Claude was removed.
  LOCAL_LLM_URL             default http://192.168.99.9:8080
  LOCAL_LLM_MODEL           default qwen4-35b-a3b
  LOCAL_EMBED_URL           default http://192.168.99.9:11434
  LOCAL_LLM_TIMEOUT         seconds per request, default 300
  LOCAL_LLM_MAX_INPUT_CHARS default 60000 (roughly what fits a 32K context
                            next to AGENTS.md and the answer)

Stdlib only. Log lines go to stdout, which run.sh sends to logs/cron.log.
Exit 0 when a report was written, 1 when nothing was.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

import tempfile
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import agentlib  # noqa: E402
import factcheck  # noqa: E402

AGENT_ENV = agentlib.AGENT_ENV
KEYS = ("LLM_MODE", "LOCAL_LLM_URL", "LOCAL_LLM_MODEL", "LOCAL_EMBED_URL", "LOCAL_LLM_TIMEOUT",
        "LOCAL_LLM_MAX_INPUT_CHARS", "XAI_API_KEY", "XAI_MODEL", "XAI_URL")
DEFAULTS = {
    "LLM_MODE": "auto",
    "LOCAL_LLM_URL": "http://192.168.99.9:8080",
    "LOCAL_LLM_MODEL": "qwen4-35b-a3b",
    "LOCAL_EMBED_URL": "http://192.168.99.9:11434",
    "LOCAL_LLM_TIMEOUT": "300",
    "LOCAL_LLM_MAX_INPUT_CHARS": "60000",
    "XAI_API_KEY": "",
    "XAI_MODEL": "grok-4.7",
    "XAI_URL": "https://api.x.ai/v1",
}

LOCAL_RULES = """

## How this run works
You have no tools. The whole input is in the user message between <input> and </input>. Reply with
only the report in Markdown, saved verbatim: no preamble, no closing remarks, no code fence around it.
The verdict line comes first (after the title, if one is asked for), unless the agent's own
instructions say to put it last; then it is the last line.
"""


def log(msg):
    print(f"{datetime.datetime.now().astimezone().isoformat(timespec='seconds')}: "
          f"[llm-report] {msg}", flush=True)


def load_settings():
    cfg = dict(DEFAULTS)
    cfg.update(agentlib.load_env(keys=KEYS, path=AGENT_ENV))
    return cfg


def call_local(cfg, system, user, think=0):
    body = json.dumps({
        "model": cfg["LOCAL_LLM_MODEL"],
        "max_tokens": 6144 + think,
        "temperature": 0.2,
        "reasoning_effort": ("high" if think else "low"),  # Qwen4 chat template accepts low, high, xhigh (not medium)
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }).encode()
    req = urllib.request.Request(
        cfg["LOCAL_LLM_URL"].rstrip("/") + "/v1/chat/completions", data=body, method="POST",
        headers={"Content-Type": "application/json"})
    last = None
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(req, timeout=float(cfg["LOCAL_LLM_TIMEOUT"])) as r:
                data = json.load(r)
            choice = (data.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            text = (msg.get("content") or "").strip()
            if choice.get("finish_reason") == "length":
                raise RuntimeError("answer cut off at max_tokens")
            if not text:
                raise RuntimeError("empty answer")
            u = data.get("usage") or {}
            usage = {
                "input_tokens": u.get("prompt_tokens", u.get("input_tokens", 0)),
                "output_tokens": u.get("completion_tokens", u.get("output_tokens", 0)),
            }
            return text, usage
        except (urllib.error.URLError, TimeoutError, OSError, ValueError,
                RuntimeError) as e:
            last = e
            if isinstance(e, urllib.error.HTTPError):  # keep the server's reason so failures are self-diagnosing
                try:
                    detail = " ".join(e.read(2000).decode("utf-8", "replace").split())[:300]
                except Exception:
                    detail = ""
                if detail:
                    last = f"HTTP Error {e.code}: {e.reason}: {detail}"
            if attempt == 1 and not isinstance(e, RuntimeError):
                time.sleep(10)
                continue
            break
    raise RuntimeError(f"local model failed: {last}")


def clean(text):
    m = re.fullmatch(r"```(?:markdown|md)?\s*\n(.*?)\n```", text.strip(), re.S)
    return (m.group(1) if m else text).strip() + "\n"


VERDICT_RE = re.compile(r"^(nothing actionable\b|needs attention\b)", re.I)


def _norm_verdict(s):
    s = re.sub(r"^[-*+]\s+", "", s.strip())
    s = re.sub(r"[*_>`]", "", s).strip()
    return re.sub(r"^verdict\s*:\s*", "", s, flags=re.I).strip()


def _content_lines(text):
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or set(s) <= set("-=*_ "):
            continue
        out.append(s)
    return out


def verdict_line(text, last_ok=False):
    """The report's verdict: the first line that isn't a heading, normalized as before. With last_ok (--verdict-last,
    attack-stories puts the explanation first), if that line isn't a verdict but the last line is
    (Nothing actionable / Needs attention: ...), the last line."""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or set(s) <= set("-=*_ "):
            continue
        s = re.sub(r"[*_>`]", "", s).strip()
        first = re.sub(r"^verdict\s*:\s*", "", s, flags=re.I)
        break
    else:
        return ""
    if last_ok and not VERDICT_RE.match(first):
        lines = _content_lines(text)
        if len(lines) > 1 and VERDICT_RE.match(_norm_verdict(lines[-1])):
            return _norm_verdict(lines[-1])
    return first


def is_ok(verdict, phrases):
    v = verdict.casefold()
    return any(p.casefold() in v for p in phrases)


def call_grok_cli(cfg, prompt):
    """The Grok Build CLI on the subscription sign-in (`grok login`), every tool denied, from an empty folder."""
    exe = shutil.which("grok") or os.path.expanduser("~/.local/bin/grok")
    with tempfile.TemporaryDirectory() as empty, tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
        f.write(prompt)
        f.flush()
        cmd = [exe, "--prompt-file", f.name, "--max-turns", "3", "--permission-mode", "dontAsk",
               "--disable-web-search", "--no-subagents", "--no-memory", "--no-plan"]
        for tool in ("Bash", "Read", "Edit", "Write", "Grep", "WebFetch", "MCPTool"):
            cmd += ["--deny", tool]
        # Output goes to a file, not a pipe: a helper Grok leaves behind would hold a pipe open past the timeout.
        with tempfile.TemporaryFile("w+") as out:
            try:
                p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                     cwd=empty, start_new_session=True)
            except OSError as e:
                raise RuntimeError(f"grok failed: {e}")
            try:
                rc = p.wait(timeout=float(cfg["LOCAL_LLM_TIMEOUT"]))
            except subprocess.TimeoutExpired:
                raise RuntimeError("grok timed out")
            finally:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
            out.seek(0)
            text = out.read().strip()
    if rc != 0 or not text:
        raise RuntimeError(f"grok exited {rc}")
    return text


def call_grok(cfg, system, user):
    """One Grok answer: the xAI API when XAI_API_KEY is set, else the signed-in CLI.
    Raises RuntimeError on any failure."""
    if not cfg["XAI_API_KEY"]:
        return call_grok_cli(cfg, system + "\n\n" + user)
    body = json.dumps({"model": cfg["XAI_MODEL"], "messages": [
        {"role": "system", "content": system}, {"role": "user", "content": user}]}).encode()
    req = urllib.request.Request(
        cfg["XAI_URL"].rstrip("/") + "/chat/completions", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + cfg["XAI_API_KEY"],
                 "User-Agent": "lab-llm-report"})
    try:
        with urllib.request.urlopen(req, timeout=float(cfg["LOCAL_LLM_TIMEOUT"])) as r:
            text = (json.load(r)["choices"][0]["message"]["content"] or "").strip()
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError) as e:
        raise RuntimeError(f"grok failed: {e}")
    if not text:
        raise RuntimeError("grok returned an empty answer")
    return text


def run_grok(cfg, args):
    """Grok over the xAI API: the prompt and the input go in the request, the reply is the report."""
    try:
        with open(args.input, errors="replace") as f:
            data = f.read()
        system = agentlib.load_prompt(args.prompt_file) + LOCAL_RULES
        text = call_grok(cfg, system, f"{args.task}\n\n<input>\n{data}\n</input>")
    except (OSError, RuntimeError) as e:
        log(f"{e}, skipping Grok")
        return False
    os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
    with open(args.report, "w") as f:
        f.write(clean(text))
    return True


def run_backup(cfg, args):
    """Grok is the only outside model; return "Grok" if it wrote the report, else None."""
    if args.backup_input:
        args = argparse.Namespace(**{**vars(args), "input": args.backup_input})
    return "Grok" if run_grok(cfg, args) else None


def write(path, text, footer):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write(text.rstrip("\n") + f"\n\n---\n_{footer}_\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--input", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--task", required=True, help="the job, without file paths")
    ap.add_argument("--ok-verdict", action="append", default=[],
                    help="verdict phrase meaning nothing to flag (repeatable)")
    ap.add_argument("--no-escalate-on-flag", action="store_true")
    ap.add_argument("--prompt-file", "--claude-md", dest="prompt_file", default="AGENTS.md",
                    help="the agent's prompt file (default AGENTS.md; --claude-md is the old name, still accepted)")
    ap.add_argument("--backup-rotate", action="store_true",
                    help="deprecated, no effect: the backup is always Grok (kept so callers still run)")
    ap.add_argument("--backup-input", help="file Grok gets instead of --input")
    ap.add_argument("--think", type=int, default=0,
                    help="thinking-token budget for the local model (0 = off, the default)")
    ap.add_argument("--max-turns", type=int, default=6)
    ap.add_argument("--verdict-last", action="store_true",
                    help="the agent's instructions put the verdict on the last line (attack-stories); a verdict-first report still works")
    ap.add_argument("--check-facts", action="store_true",
                    help="reject a local draft that states facts not in the input (lib/factcheck.py)")
    args = ap.parse_args()
    cfg = load_settings()
    mode = cfg["LLM_MODE"].lower()
    name = os.path.basename(args.report)
    checked = {"ok": False}   # set once a local draft passed --check-facts

    def escalate(reason, draft=None):
        if mode == "local":
            if draft is None:
                log(f"{name}: {reason}; LLM_MODE=local, not escalating, no report")
                return 1
            write(args.report, draft, f"Written by {cfg['LOCAL_LLM_MODEL']} (local"
                  f"{', fact-checked' if checked['ok'] else ''}); {reason}, not escalated (LLM_MODE=local)")
            log(f"{name}: {reason}; kept local report (LLM_MODE=local)")
            return 0
        who = "Grok"
        log(f"{name}: {reason}; escalating to {who}")
        writer = run_backup(cfg, args)
        if writer:
            with open(args.report, "a") as f:
                f.write(f"\n---\n_Written by {writer} ({reason})._\n")
            log(f"{name}: written by {writer}")
            return 0
        if draft is not None:
            write(args.report, draft, f"Written by {cfg['LOCAL_LLM_MODEL']} (local); "
                  f"{reason}, and the Grok escalation failed")
            log(f"{name}: Grok failed, kept the local draft as the report")
            return 0
        log(f"{name}: no report written")
        return 1

    if mode == "claude":
        log(f"{name}: LLM_MODE=claude is no longer supported: Claude was removed; use auto, local or grok")
        return 1
    if mode == "grok":
        return escalate("LLM_MODE=grok")
    if mode not in ("auto", "local"):
        log(f"{name}: unknown LLM_MODE={mode}; use auto, local or grok")
        return 1

    try:
        with open(args.input, errors="replace") as f:
            data = f.read()
        system = agentlib.load_prompt(args.prompt_file) + LOCAL_RULES
    except OSError as e:
        log(f"{name}: cannot read input or AGENTS.md: {e}")
        return 1
    if not data.strip():
        data = "(the input file is empty)"
    limit = int(cfg["LOCAL_LLM_MAX_INPUT_CHARS"])
    if len(data) > limit:
        return escalate(f"input is {len(data)} chars, over the local limit of {limit}")

    user = f"{args.task}\n\n<input>\n{data}\n</input>"
    t0 = time.monotonic()
    try:
        text, usage = call_local(cfg, system, user, args.think)
    except RuntimeError as e:
        return escalate(str(e))
    text = clean(text)
    if args.check_facts:
        probs = factcheck.check(text, data)
        if probs:
            log(f"{name}: local draft failed the fact check ({'; '.join(probs[:6])}), retrying once")
            retry = (user + "\n\nYour previous draft stated these, which are not in the input: "
                     + "; ".join(probs[:12]) + ". Write the report again using only facts that appear in the input.")
            try:
                text2, usage2 = call_local(cfg, system, retry, args.think)
            except RuntimeError as e:
                return escalate(f"fact check failed and the retry failed: {e}")
            text2 = clean(text2)
            usage = {k: (usage.get(k) or 0) + (usage2.get(k) or 0) for k in ("input_tokens", "output_tokens")}
            probs2 = factcheck.check(text2, data)
            if probs2:
                draft_dir = os.path.join(os.path.dirname(args.report) or ".", ".local")
                os.makedirs(draft_dir, exist_ok=True)
                write(os.path.join(draft_dir, name), text2,
                      f"Local draft by {cfg['LOCAL_LLM_MODEL']} REJECTED: not in the input: {'; '.join(probs2[:12])}")
                return escalate(f"local draft failed the fact check twice ({'; '.join(probs2[:4])})")
            text = text2
            log(f"{name}: retry passed the fact check")
        checked["ok"] = True
    secs = time.monotonic() - t0
    stats = (f"{usage.get('input_tokens', '?')} in / {usage.get('output_tokens', '?')} "
             f"out tokens, {secs:.0f} s" + (", fact-checked" if args.check_facts else ""))
    verdict = verdict_line(text, args.verdict_last)

    if not args.ok_verdict or is_ok(verdict, args.ok_verdict):
        write(args.report, text, f"Written by {cfg['LOCAL_LLM_MODEL']} (local, {stats})")
        log(f"{name}: written locally ({stats}), verdict: {verdict[:80]}")
        return 0

    if args.no_escalate_on_flag:
        write(args.report, text, f"Written by {cfg['LOCAL_LLM_MODEL']} (local, {stats})")
        log(f"{name}: written locally ({stats}), flagged, not escalated by design: {verdict[:80]}")
        return 0

    draft_dir = os.path.join(os.path.dirname(args.report) or ".", ".local")
    os.makedirs(draft_dir, exist_ok=True)
    write(os.path.join(draft_dir, name), text,
          f"Local draft by {cfg['LOCAL_LLM_MODEL']} ({stats}); escalated to Grok")
    return escalate(f"local model flagged: {verdict[:80]}", draft=text)


if __name__ == "__main__":
    sys.exit(main())
