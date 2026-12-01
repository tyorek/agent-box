"""factcheck (lib/factcheck.py) -- check that a local-model report only states facts that are in its input.

A small model writing about a JSON input sometimes moves a value from one entry to another or invents one (on
2026-11-30 a summary of story 093fe22359 got an invented "Initial Access and Command and Control" chain, an invented
level 7 and another story's 07:15). This finds the checkable facts in the model's text and confirms each one appears
in the input; anything that doesn't is returned as a problem. It's deliberately narrow: only token types that can be
matched exactly, so a clean report never fails.

Checked: IPv4 and IPv6 addresses, 10-hex story ids, ATT&CK technique IDs (T1234, T1234.001), ATT&CK tactic names
that can't be ordinary words (Initial Access, Command and Control, Lateral Movement...), clock times (HH:MM, 12- or
24-hour; accepted when the input has that time as text or an ISO timestamp that converts to it in UTC, CST or CDT),
"level N" (N must be a level in the input), "<x> severity" / "severity <x>", and "rule N" (N must be in the input).
Not checked: free prose, host and user names, counts. Stdlib only.
"""
import datetime as dt
import re

TACTICS_STRICT = ["Reconnaissance", "Resource Development", "Initial Access", "Privilege Escalation", "Defense Evasion",
                  "Credential Access", "Lateral Movement", "Command and Control", "Exfiltration"]
# Execution, Persistence, Discovery, Collection and Impact are ordinary English words; not checked.
OFFSETS = (0, -5, -6)   # UTC, CDT, CST

IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
STORY_ID = re.compile(r"(?<![0-9a-f])(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{10}(?![0-9a-f])")
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
TIME = re.compile(r"(?<![\d:.])([01]?\d|2[0-3]):([0-5]\d)(?::[0-5]\d)?(?:\s*([AaPp])\.?[Mm]\.?)?(?![\d:])")
LEVEL = re.compile(r"\blevels?\s*(?:of\s*)?(\d{1,2})\b", re.I)
SEVERITY = re.compile(r"\b(critical|high|medium|low)[- ]severity\b|\bseverity\s*(?:is\s*|of\s*|[:=]\s*)?(critical|high|medium|low)\b", re.I)
RULE = re.compile(r"\brules?\s*(?:id\s*)?#?(\d{3,6})\b", re.I)
ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})")


def _ipv6(tok):
    """An IPv6 address rather than a time, MAC-ish fragment or ratio: 3+ groups and a hex letter or '::'."""
    groups = tok.split(":")
    if len(groups) < 3 or not any(groups):
        return False
    return "::" in tok or any(c in "abcdefABCDEF" for c in tok)


def _clock(h, m, ampm):
    h = int(h)
    if ampm:
        a = ampm.lower()
        if h == 12:
            h = 0 if a == "a" else 12
        elif a == "p":
            h += 12
    return f"{h:02d}:{m}"


def _times_in(source):
    """Every HH:MM the input supports: written times, and ISO timestamps shown in UTC, CDT or CST."""
    out = {_clock(h, m, ap) for h, m, ap in TIME.findall(source)}
    for s in ISO.findall(source):
        try:
            t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            continue
        for off in OFFSETS:
            out.add(t.astimezone(dt.timezone(dt.timedelta(hours=off))).strftime("%H:%M"))
    return out


def _levels_in(source):
    lv = set(re.findall(r'"(?:max_)?level"\s*:\s*"?(\d{1,2})', source))
    lv |= {m for m in LEVEL.findall(source)}
    lv |= set(re.findall(r"\bL(\d{1,2})\b", source))
    return lv


def _severities_in(source):
    return {s.lower() for s in re.findall(r'"severity"\s*:\s*"(critical|high|medium|low)"', source, re.I)} | \
           {(a or b).lower() for a, b in SEVERITY.findall(source)}


def check(text, source):
    """Return a list of problems: facts in `text` that `source` doesn't contain. Empty list = clean."""
    src_l = source.lower()
    probs = []

    def need(kind, tok, ok):
        if not ok:
            p = f"{kind} {tok}"
            if p not in probs:
                probs.append(p)

    for ip in IPV4.findall(text):
        need("IP", ip, ip in source)
    for tok in IPV6.findall(text):
        if _ipv6(tok):
            need("IP", tok, tok.lower() in src_l)
    for sid in STORY_ID.findall(text):
        need("id", sid, sid in src_l)
    for t in TECHNIQUE.findall(text):
        need("technique", t, t.lower() in src_l)
    for tac in TACTICS_STRICT:
        if re.search(r"\b" + re.escape(tac) + r"\b", text, re.I):
            need("tactic", tac, re.search(r"\b" + re.escape(tac.lower()) + r"\b", src_l) is not None)
    times = None
    for h, m, ap in TIME.findall(text):
        times = times if times is not None else _times_in(source)
        c = _clock(h, m, ap)
        need("time", c, c in times)
    levels = None
    for n in LEVEL.findall(text):
        levels = levels if levels is not None else _levels_in(source)
        need("level", n, n in levels)
    sevs = None
    for a, b in SEVERITY.findall(text):
        sevs = sevs if sevs is not None else _severities_in(source)
        s = (a or b).lower()
        need("severity", s, s in sevs)
    for n in RULE.findall(text):
        need("rule", n, re.search(r"(?<!\d)" + n + r"(?!\d)", source) is not None)
    return probs
