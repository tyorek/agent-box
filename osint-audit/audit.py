#!/usr/bin/env python3
"""osint-audit: Grok audit gate between the local model's OSINT digest and publication.

Usage: audit.py <reports/DATE.md> <reports/.raw/DATE.json>

Exit 0: publishable (audit passed, or corrections were applied in place).
Exit 2: held. The report is moved to reports/.held/ so nothing (Homepage publish,
        daily-digest roll-up) can pick up an unaudited digest.
Fails closed: if Grok can't be reached or its verdict can't be trusted, the digest is held.
Originals of corrected digests are kept in reports/.gemma/.
"""
import datetime as dt
import json
import os
import re
import shutil
import signal
import tempfile
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import agentlib  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))  # holds the auditor's AGENTS.md
LOG = os.path.join(HERE, "audit-log.jsonl")
TIERS = ("corroborated", "contested", "unverified", "framing")  # osint.py render order
LABELS = {"corroborated": "Corroborated across outlets", "contested": "Contested",
          "unverified": "Unverified",
          "framing": "Framing (how each side describes it)"}
TYPES = {"label_conflict", "overclaimed", "underclaimed", "misattributed",
         "phantom_source", "uncited"}
MD_PATH = None


def say(msg):
    stamp = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    print(f"{stamp}: [osint-audit] {msg}", flush=True)


def record(entry):
    with open(LOG, "a") as f:
        f.write(json.dumps({"date": dt.date.today().isoformat(), **entry}) + "\n")


def hold(reason, kind="content"):
    """kind: usage-limit and auth clear on their own, so run.sh re-audits those reports on its next run."""
    say(f"HOLD ({kind}): {reason}")
    record({"verdict": "hold", "kind": kind, "reason": reason})
    if MD_PATH and os.path.exists(MD_PATH):
        held = os.path.join(os.path.dirname(MD_PATH), ".held")
        os.makedirs(held, exist_ok=True)
        shutil.move(MD_PATH, os.path.join(held, os.path.basename(MD_PATH)))
        say(f"moved unaudited report to {held}/")
    sys.exit(2)


def grok_bin():
    return shutil.which("grok") or os.path.expanduser("~/.local/bin/grok")


def ask_grok(bundle):
    """Grok Build CLI on the subscription sign-in, run in this folder so it reads the auditor's AGENTS.md.

    Web access for source checks: web search and fetch stay enabled (no --disable-web-search), and
    --permission-mode dontAsk allows only what is explicitly allowed, so WebFetch and WebSearch are
    allowed and every other tool (Bash, Read, Edit, Write, Grep, MCPTool) is denied. The verdict comes
    back on stdout and audit.py applies it, as with the previous auditor."""
    prompt = ("Audit today's OSINT digest per AGENTS.md. Return only the JSON verdict.\n\n"
              "<stories>\n" + json.dumps(bundle, ensure_ascii=False, indent=1) + "\n</stories>\n")
    exe = grok_bin()
    try:   # AGENTS.md with its @imports expanded, as load_prompt gives every other model
        rules = agentlib.load_prompt(os.path.join(HERE, "AGENTS.md"))
    except OSError as e:
        hold(f"cannot read AGENTS.md ({e})", "setup")
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
        f.write(prompt)
        f.flush()
        cmd = [exe, "--prompt-file", f.name, "--max-turns", "15", "--permission-mode", "dontAsk",
               "--allow", "WebFetch", "--allow", "WebSearch", "--rules", rules,
               "--no-subagents", "--no-memory", "--no-plan"]
        for tool in ("Bash", "Read", "Edit", "Write", "Grep", "MCPTool"):
            cmd += ["--deny", tool]
        # Output goes to files, not pipes: a helper Grok leaves behind would hold a pipe open past the timeout.
        with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as err:
            try:
                p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                     cwd=HERE, start_new_session=True)
            except OSError:
                hold("grok CLI not found", "setup")
            try:
                rc = p.wait(timeout=900)
            except subprocess.TimeoutExpired:
                rc = None
            finally:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
            out.seek(0); err.seek(0)
            stdout, stderr = out.read(), err.read()
    if rc is None:
        hold("Grok audit timed out", "timeout")
    if rc != 0 or not stdout.strip():
        hold(*grok_error(rc, stdout, stderr))
    try:
        return json.loads(stdout[stdout.find("{"): stdout.rfind("}") + 1])
    except Exception as e:
        with open(os.path.join(HERE, "last-raw.txt"), "w") as f:
            f.write(stdout)
        hold(f"malformed verdict ({e}); raw reply in last-raw.txt")


def grok_error(rc, stdout, stderr):
    """Reason and kind for a failed grok call; the whole output goes to last-error.txt."""
    out = (stdout or "").strip()
    with open(os.path.join(HERE, "last-error.txt"), "w") as f:
        f.write(f"exit {rc}\n--- stdout\n{out}\n--- stderr\n{stderr or ''}")
    msg = ((stderr or "").strip() or out)
    if re.search(r"usage limit|limit reached|rate.?limit|resets? (at|in)|\b429\b|overloaded|quota", msg, re.I):
        kind = "usage-limit"
    elif re.search(r"authenticat|\b401\b|log ?in|invalid (bearer|api|token)|expired|not signed in", msg, re.I):
        kind = "auth"
    else:
        kind = "grok-error"
    return f"grok exited {rc}: {msg[:400]}", kind


def validate(v, raw):
    if v.get("verdict") not in ("pass", "corrected", "hold"):
        hold(f"unknown verdict {v.get('verdict')!r}")
    corr = v.get("corrections") or []
    if not isinstance(corr, list):
        hold("corrections is not a list")
    seen = set()
    for c in corr:
        try:
            i, j = int(c["story"]), int(c["claim_index"])
            claim = raw[i]["claims"][j]
        except Exception:
            hold(f"correction points at a story/claim that doesn't exist: {c}")
        if (i, j) in seen:
            hold(f"two corrections for story {i} claim {j}")
        seen.add((i, j))
        if c.get("new_tier") not in TIERS + ("drop",):
            hold(f"bad new_tier in {c}")
        if c.get("type") not in TYPES:
            hold(f"bad correction type in {c}")
        c["story"], c["claim_index"], c["_old"] = i, j, dict(claim)
    return corr


def apply(raw, corr):
    touched = set()
    for c in corr:
        st, claim = raw[c["story"]], raw[c["story"]]["claims"][c["claim_index"]]
        touched.add(c["story"])
        if c["new_tier"] == "drop":
            claim["_drop"] = True
            continue
        drop = set(c.get("drop_sources") or [])
        if drop:
            keep = [(s, q) for s, q in zip(claim.get("sources", []),
                                           claim.get("quotes") or [None] * len(claim.get("sources", [])))
                    if s not in drop]
            claim["sources"] = [s for s, _ in keep]
            if claim.get("quotes") is not None:
                claim["quotes"] = [q for _, q in keep]
        claim["tier"] = c["new_tier"]
        if c.get("claim_text"):
            claim["claim"] = c["claim_text"]
        if c.get("note"):
            claim["note"] = c["note"]
        claim["audit"] = {"type": c["type"], "from": c["_old"].get("tier"), "reason": c.get("reason", "")}
    for i in touched:
        raw[i]["claims"] = [cl for cl in raw[i]["claims"] if not cl.get("_drop")]
    return touched


def render_claims(st, sep):
    """Mirror of the claim section of osint.py fmt_story()."""
    ids = st.get("ids") or {}

    def srcs(c):
        return ", ".join(f"[{ids[s]['outlet']}]({ids[s]['link']})" for s in c.get("sources", []) if s in ids)

    out = []
    for key in TIERS:
        rows = [c for c in st.get("claims", []) if c.get("tier") == key]
        if rows:
            out.append(f"**{LABELS[key]}**")
            for c in rows:
                note = f" _({c['note']})_" if c.get("note") else ""
                out.append(f"- {str(c.get('claim', '')).strip()} {sep} {srcs(c)}{note}")
    if not st.get("claims"):
        out.append("_All claims removed by audit._")
    return out


def rewrite_md(md, raw, touched):
    lines = md.split("\n")
    m = re.search(r"^- .+? ([—–-]) \[", md, re.M)
    sep = m.group(1) if m else "—"
    starts = [k for k, l in enumerate(lines) if l.startswith("### ")]
    if len(starts) != len(raw):
        hold(f"digest has {len(starts)} stories but raw has {len(raw)}; can't map corrections")
    for i, s in enumerate(starts):
        if lines[s][4:].strip() != str(raw[i].get("headline", "")).strip():
            hold(f"story {i} headline in digest doesn't match raw; can't map corrections")
    for i in sorted(touched, reverse=True):  # bottom-up keeps earlier offsets valid
        s = starts[i]
        e = s + 1
        while e < len(lines) and not lines[e].startswith(("### ", "## ")) and lines[e] != "---":
            e += 1
        block = lines[s:e]
        head = block[:2] if len(block) > 1 and block[1].startswith("*Coverage") else block[:1]
        rest = [l for l in block[len(head):]
                if not (l.startswith("- ") or re.fullmatch(r"\*\*.+\*\*", l) or l.startswith("_All claims removed"))]
        lines[s:e] = head + render_claims(raw[i], sep) + rest
    md = "\n".join(lines)
    ncorr = sum(1 for st in raw for c in st.get("claims", []) if c.get("tier") == "corroborated")
    return re.sub(r"\d+ corroborated facts", f"{ncorr} corroborated facts", md, count=1)


def main():
    global MD_PATH
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    MD_PATH, raw_path = (os.path.abspath(a) for a in sys.argv[1:3])
    try:
        md = open(MD_PATH).read()
        raw = json.load(open(raw_path))
    except Exception as e:
        hold(f"cannot read inputs: {e}")
    if not isinstance(raw, list):
        hold("raw JSON is not a story list")

    bundle = [{"story": i, "headline": s.get("headline"), "world": s.get("world"),
               "mode": s.get("mode"), "sources": s.get("ids") or {},
               "claims": [{"claim_index": j, **c} for j, c in enumerate(s.get("claims") or [])]}
              for i, s in enumerate(raw)]
    if not any(b["claims"] for b in bundle):
        say("no judged claims to audit")
        record({"verdict": "pass", "corrections": 0, "note": "no judged claims"})
        return 0

    say(f"auditing {sum(len(b['claims']) for b in bundle)} claims in {len(bundle)} stories")
    v = ask_grok(bundle)
    corr = validate(v, raw)
    if v["verdict"] == "hold":
        hold(v.get("hold_reason") or "auditor judged the digest unsalvageable")

    if not corr:
        with open(MD_PATH, "a") as f:
            f.write("\n_Audited by Grok: no corrections._\n")
        record({"verdict": "pass", "corrections": 0})
        say("passed with no corrections")
        return 0

    reports = os.path.dirname(MD_PATH)
    keep = os.path.join(reports, ".gemma")
    os.makedirs(keep, exist_ok=True)
    shutil.copy2(MD_PATH, os.path.join(keep, os.path.basename(MD_PATH)))
    shutil.copy2(raw_path, os.path.join(keep, os.path.basename(raw_path)))

    touched = apply(raw, corr)
    md = rewrite_md(md, raw, touched)
    notes = ["", "## Audit (Grok)", "",
             f"{len(corr)} correction(s) to the local model's labels:"]
    for c in corr:
        old = c["_old"]
        new = c["new_tier"] if c["new_tier"] != "drop" else "removed"
        notes.append(f"- **{raw[c['story']]['headline']}**: {str(old.get('claim', '')).strip()[:140]}"
                     f" ({old.get('tier')} → {new}, {c['type']}). {c.get('reason', '')}")
    with open(MD_PATH, "w") as f:
        f.write(md.rstrip("\n") + "\n" + "\n".join(notes) + "\n")
    with open(raw_path, "w") as f:
        json.dump(raw, f, indent=1, default=str)

    kinds = {}
    for c in corr:
        kinds[c["type"]] = kinds.get(c["type"], 0) + 1
    record({"verdict": "corrected", "corrections": len(corr), "kinds": kinds})
    say(f"applied {len(corr)} correction(s): {kinds}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
