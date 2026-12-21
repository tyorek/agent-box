#!/usr/bin/env python3
"""draft_roundup.py -- Qwen4 first-draft X + Facebook policy roundup from an audited OSINT digest.

Usage: python3 draft_roundup.py <reports/YYYY-MM-DD.md> [--out reports/roundup-YYYY-MM-DD.json]

Asks the local model on CT 210 (llama-server, OpenAI-compatible API) to write a compact first draft
in the admin's policy-roundup format, then writes the webhook payload
  {"date": ..., "source": "qwen4-first-draft", "x_draft": ..., "fb_draft": ...}
to --out (default reports/roundup-YYYY-MM-DD.json next to the report) and prints it to stdout.
Dani's webhook wake truncates payloads after a few KB, so the payload is hard-capped at 3,300
UTF-8 bytes (trimmed at line boundaries with "..." only if the model overshoots).

Settings come from the environment only (run.sh has already sourced agent.env):
  LLM_URL or LOCAL_LLM_URL  default http://192.168.99.9:8080
  LOCAL_LLM_MODEL           default qwen4-35b-a3b
Exit 0 on success, 1 on any failure (caller treats it as a non-fatal warning).
"""
import argparse
import datetime as dt
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

# CT 107 has IPv6 but the RB5009 drops its v6 egress; prefer IPv4 answers (as osint.py does).
_GAI = socket.getaddrinfo


def _prefer_v4(host, *args, **kwargs):
    res = _GAI(host, *args, **kwargs)
    return [r for r in res if r[0] == socket.AF_INET] or res


socket.getaddrinfo = _prefer_v4

LLM_URL = (os.environ.get("LLM_URL") or os.environ.get("LOCAL_LLM_URL") or "http://192.168.99.9:8080").rstrip("/")
MODEL = os.environ.get("LOCAL_LLM_MODEL") or "qwen4-35b-a3b"
TIMEOUT = float(os.environ.get("LOCAL_LLM_TIMEOUT") or 420)
MAX_BYTES = 3300
X_MAX = 1350
FB_MAX = 1550
SOURCE = "qwen4-first-draft"
MARKERS = ("\u2705", "\u2696\ufe0f", "\u26a0\ufe0f", "\U0001f5e3\ufe0f")
FENCE = chr(96) * 3

SYSTEM = """You write the first draft of a daily US policy roundup for X and for Facebook, from an audited news digest.

Tone: plain, direct, neutral. No lecturing, no opinion, no hashtags, no emoji other than the markers below, no preamble.

Format (same as the owner's roundups):
- First line: "Policy roundup, <Mon D>." e.g. "Policy roundup, Dec 20."
- Then numbered stories, each with a short title line ("1. Kelly ruling"), followed by its claim lines.
- Every claim line starts with exactly one verification marker:
  \u2705 = corroborated across outlets
  \u2696\ufe0f = contested (outlets report conflicting facts or numbers)
  \u26a0\ufe0f = single source / unverified (one outlet, one lean bucket, or "combines accounts that may differ")
  \U0001f5e3\ufe0f = framing (outlets describe the same thing differently)
- Each marker line is its own line. Never put two markers on the same line.
- Name the outlet(s) in parentheses at the end of a claim, short names (BBC, NYT, Fox, WSJ, The Hill, CBS, Wash. Times, NY Post, Al Jazeera...).
- A story the digest marks "Not judged" has no verified claims: give it one \u26a0\ufe0f line that only restates its headline, attributed to the outlets listed.
- If space allows, end with a short "World" section for the world stories.
- No URLs.

Truth rules: use ONLY facts, numbers, names and attributions written in the digest. Never add facts, numbers, dates or URLs that are not in it. Keep the digest's tiers: do not upgrade an unverified claim to \u2705.

Length: x_draft at most 1,250 characters, fb_draft at most 1,450 characters. Cover the top US stories first; drop lower stories or minor claims to fit. fb_draft may carry a little more detail than x_draft.

Reply with JSON only, no code fence:
{"x_draft": "...", "fb_draft": "..."}
Use \n for line breaks inside the JSON strings."""


def log(msg):
    print(f"{dt.datetime.now().astimezone().isoformat(timespec='seconds')}: [draft-roundup] {msg}",
          file=sys.stderr, flush=True)


def compact_report(text):
    """Drop feed health, the run footer and link URLs; keep stories, primary documents and the audit notes."""
    text = re.split(r"\n## Feed health", text, maxsplit=1)[0]
    text = re.sub(r"\]\((?:https?://)[^)]*\)", "]", text)
    text = re.sub(r"https?://\S+", "", text)
    return text.strip()


def health_ok():
    try:
        with urllib.request.urlopen(LLM_URL + "/health", timeout=10) as r:
            status = json.load(r).get("status")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"llama-server /health HTTP {e.code}")
    except Exception:  # noqa: BLE001  unreachable: let the chat call report the real error
        return
    if status != "ok":
        raise RuntimeError(f"llama-server /health status={status!r}")


def call_model(report, date):
    user = (f"Digest date: {date}\n\nAudited digest:\n<input>\n{report}\n</input>\n\n"
            "Write the X and Facebook first drafts as JSON.")
    body = json.dumps({
        "model": MODEL,
        "max_tokens": 12000,  # reasoning_effort low still thinks ~2-3K tokens before the JSON
        "temperature": 0.2,
        "reasoning_effort": "low",
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
    }).encode()
    req = urllib.request.Request(LLM_URL + "/v1/chat/completions", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        data = json.load(r)
    choice = (data.get("choices") or [{}])[0]
    text = ((choice.get("message") or {}).get("content") or "").strip()
    finish = choice.get("finish_reason")
    if finish == "length":
        raise RuntimeError("answer cut off at max_tokens")
    if not text:
        raise RuntimeError("empty answer from the model")
    return text, finish


def parse_answer(text):
    text = text.strip()
    if text.startswith(FENCE):
        text = re.sub("^" + FENCE + r"(?:json)?\s*|\s*" + FENCE + "$", "", text).strip()
    try:
        obj = json.loads(text)
    except ValueError:
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            raise RuntimeError("model answer is not JSON")
        obj = json.loads(m.group(0))
    x, fb = obj.get("x_draft"), obj.get("fb_draft")
    if not isinstance(x, str) or not isinstance(fb, str) or not x.strip() or not fb.strip():
        raise RuntimeError("model JSON lacks x_draft or fb_draft")
    return x, fb


_MARK_RE = re.compile("(" + "|".join(re.escape(m) for m in MARKERS) + ")")


def normalize(draft):
    """Put every verification marker on its own line; tidy blank lines and trailing spaces."""
    out = []
    for line in draft.replace("\r\n", "\n").split("\n"):
        parts = _MARK_RE.split(line)
        n_marks = (len(parts) - 1) // 2
        if n_marks <= 1:
            out.append(line.rstrip())
            continue
        if parts[0].strip():
            out.append(parts[0].rstrip())
        for i in range(1, len(parts), 2):
            out.append((parts[i] + parts[i + 1]).rstrip())
    text = "\n".join(out)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def trim_lines(text, limit_ok):
    """Drop whole lines from the end until limit_ok(candidate) is true, ending with '...'."""
    lines = text.removesuffix("\n...").split("\n")
    while lines:
        lines.pop()
        cand = "\n".join(lines).rstrip() + "\n..."
        if limit_ok(cand):
            return cand
    return "..."


def build_payload(date, x, fb):
    def dump(x, fb):
        return json.dumps({"date": date, "source": SOURCE, "x_draft": x, "fb_draft": fb}, ensure_ascii=False)

    if len(x) > X_MAX:
        x = trim_lines(x, lambda t: len(t) <= X_MAX)
    if len(fb) > FB_MAX:
        fb = trim_lines(fb, lambda t: len(t) <= FB_MAX)

    def size(s):
        return len(s.encode("utf-8"))

    # Byte cap: shrink whichever draft is longer (in bytes) one line at a time.
    for _ in range(500):
        if size(dump(x, fb)) <= MAX_BYTES:
            break
        if len(fb.encode()) >= len(x.encode()):
            fb = trim_lines(fb, lambda t: True)
        else:
            x = trim_lines(x, lambda t: True)
    return dump(x, fb)


def main():
    ap = argparse.ArgumentParser(description="Qwen4 first-draft X + Facebook policy roundup")
    ap.add_argument("report", help="audited digest, reports/YYYY-MM-DD.md")
    ap.add_argument("--out", help="output JSON (default reports/roundup-YYYY-MM-DD.json beside the report)")
    a = ap.parse_args()
    m = re.search(r"(\d{4}-\d{2}-\d{2})", os.path.basename(a.report))
    if not m:
        log(f"cannot read a YYYY-MM-DD date from {a.report}")
        return 1
    date = m.group(1)
    out = a.out or os.path.join(os.path.dirname(a.report) or ".", f"roundup-{date}.json")
    t0 = time.monotonic()
    try:
        with open(a.report, encoding="utf-8") as f:
            report = compact_report(f.read())
        if not report:
            raise RuntimeError("report is empty")
        health_ok()
        # One retry: a slow or over-long Qwen4 answer used to lose the day's Dani roundup for good.
        for attempt in (1, 2):
            try:
                answer, finish = call_model(report, date)
                break
            except Exception as e:  # noqa: BLE001
                if attempt == 2:
                    raise
                log(f"attempt 1 failed for {date}: {type(e).__name__}: {e}; retrying once")
        x, fb = parse_answer(answer)
        payload = build_payload(date, normalize(x), normalize(fb))
        n = len(payload.encode("utf-8"))
        if n > MAX_BYTES:
            raise RuntimeError(f"payload still {n} bytes after trimming")
        tmp = out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(payload + "\n")
        os.replace(tmp, out)
    except Exception as e:  # noqa: BLE001
        log(f"failed for {date}: {type(e).__name__}: {e}")
        return 1
    p = json.loads(payload)
    log(f"{date}: wrote {out}, {n} bytes (x {len(p['x_draft'])} chars, fb {len(p['fb_draft'])} chars), "
        f"{time.monotonic() - t0:.1f}s, finish={finish}")
    print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
