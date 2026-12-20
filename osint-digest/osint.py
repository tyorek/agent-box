#!/usr/bin/env python3
"""osint-digest: nightly cross-outlet US policy digest + trending world stories.

Run by run.sh from this folder. Stdlib only. Uses ../bin/llm-report's settings and call_local
(local model, Anthropic Messages API on ollama) and ollama's /api/embed for nomic-embed-text.
Writes reports/YYYY-MM-DD.md (+ reports/.raw/YYYY-MM-DD.json). Exit 0 when a report was written.

Pipeline (osint.py): fetch feeds.json (RSS, last ~26 h) -> embed with nomic-embed-text and cluster by
event -> keep stories covered by enough outlets across at least two lean buckets (world stories need
more coverage, or a watchlist match) -> code-level hints: attribution ("according to ...", "said in a
statement") and near-duplicate text -> judge each story twice (thinking on, then thinking off as a
cross-check) -> code checks on the result -> reports/YYYY-MM-DD.md. Primary documents (Federal Register,
Congress.gov, White House, State) are listed separately and linked to stories; they never count as a side.
AGENTS.md holds only the judge rules: it is the system prompt for every judge call.
"""
import datetime as dt
import email.utils
import html
import json
import math
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import socket

# The agents box has an IPv6 address but the RB5009 drops its v6 egress on purpose (agent-box6).
# urllib tries every address in order without happy-eyeballs, so each v6 attempt costs a full
# timeout. Prefer IPv4 answers.
_GAI = socket.getaddrinfo


def _prefer_v4(host, *args, **kwargs):
    res = _GAI(host, *args, **kwargs)
    return [r for r in res if r[0] == socket.AF_INET] or res


socket.getaddrinfo = _prefer_v4

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import agentlib  # noqa: E402
import llmreport as LLM  # noqa: E402
import xsource as XS  # noqa: E402
CFG = LLM.load_settings()
CONF = json.load(open(os.path.join(HERE, "feeds.json")))
S = CONF["settings"]
CFG["LOCAL_LLM_TIMEOUT"] = str(S.get("local_timeout", 420))
UA = "Mozilla/5.0 (X11; Linux x86_64) osint-digest/1.0 (home lab)"
NOW = dt.datetime.now(dt.timezone.utc)
TODAY = dt.datetime.now().astimezone().date()
T0 = time.monotonic()


def log(msg):
    print(f"{dt.datetime.now().astimezone().isoformat(timespec='seconds')}: [osint] {msg}", flush=True)


env_value = agentlib.env_value


def fetch(url, timeout=20, accept="application/rss+xml, application/atom+xml, application/xml, text/xml, */*"):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def clean(s):
    s = html.unescape(re.sub(r"<[^>]+>", " ", s or ""))
    return re.sub(r"\s+", " ", s).strip()


def parse_date(s):
    s = (s or "").strip()
    if not s:
        return None
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d


def parse_feed(raw):
    root = ET.fromstring(raw)
    out = []
    for el in root.iter():
        if el.tag.split("}")[-1] not in ("item", "entry"):
            continue
        f = {}
        for c in el:
            t = c.tag.split("}")[-1]
            if t == "link":
                if c.get("rel") not in (None, "alternate"):
                    continue
                val = c.get("href") or (c.text or "")
            else:
                val = c.text or ""
            f.setdefault(t, val)
        summary = f.get("description") or f.get("summary") or f.get("encoded") or f.get("content") or ""
        out.append({
            "title": clean(f.get("title")),
            "link": (f.get("link") or f.get("guid") or "").strip(),
            "summary": clean(summary)[:700],
            "date": parse_date(f.get("pubDate") or f.get("published") or f.get("updated") or f.get("date")),
        })
    return out


def collect():
    items, health = [], []
    cutoff = NOW - dt.timedelta(hours=S["window_hours"])
    for feed in CONF["feeds"]:
        try:
            got = parse_feed(fetch(feed["url"]))
        except Exception as e:  # noqa: BLE001 - report every kind of feed failure
            health.append((feed["name"], f"FAILED: {type(e).__name__}: {str(e)[:80]}"))
            continue
        kept = [i for i in got if i["title"] and (i["date"] is None or i["date"] >= cutoff)][: S["per_feed_max"]]
        health.append((feed["name"], f"ok ({len(kept)} of {len(got)} items in window)"))
        for i in kept:
            i.update(feed=feed["id"], outlet=feed["name"], bucket=feed["bucket"], section=feed["section"])
            items.append(i)
    seen, uniq = set(), []
    for i in items:
        key = i["link"] or i["title"].lower()
        if key not in seen:
            seen.add(key)
            uniq.append(i)
    return uniq, health


def embed(texts):
    url = CFG["LOCAL_LLM_URL"].rstrip("/") + "/api/embed"
    vecs = []
    for k in range(0, len(texts), 32):
        body = json.dumps({"model": "nomic-embed-text", "input": texts[k:k + 32]}).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as r:
            vecs.extend(json.load(r)["embeddings"])
    out = []
    for v in vecs:
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        out.append([x / n for x in v])
    return out


class OnCPU(Exception):
    """The local model is (partly) in system RAM: every judge call would time out (osint-digest 0008)."""


def gpu_check(where):
    """Fail the run at once when ollama reports a loaded model that is not fully in VRAM.

    /api/ps lists loaded models with size and size_vram; size_vram < size means CPU offload, which is
    what happened when the RTX 5070 fell off the bus on 2026-12-02 (0.19 tokens/s, four hours of
    timeouts). A model that is not loaded yet, or an unreachable /api/ps, is not judged here: the next
    call fails or loads normally."""
    try:
        with urllib.request.urlopen(CFG["LOCAL_LLM_URL"].rstrip("/") + "/api/ps", timeout=10) as r:
            models = json.load(r).get("models") or []
    except Exception:  # noqa: BLE001
        return
    for m in models:
        size, vram = int(m.get("size") or 0), int(m.get("size_vram") or 0)
        if size and vram < size * 0.98:
            pct = 100 * vram // size
            raise OnCPU(f"{m.get('name')} is {pct}% in VRAM ({where}); the GPU is probably off the bus")


def dot(a, b):
    return sum(x * y for x, y in zip(a, b))


def cluster(vecs, thr, gap=0.08):
    """Greedy centroid clustering with a complete-link guard: an item joins a cluster only if it is
    close to the centroid AND not far from any member, so topic blobs ("the midterms") don't chain."""
    clusters = []
    for idx, v in enumerate(vecs):
        best, bs = None, thr
        for c in clusters:
            s = dot(v, c["centroid"])
            if s >= bs and min(dot(v, vecs[j]) for j in c["members"]) >= thr - gap:
                best, bs = c, s
        if best is None:
            clusters.append({"members": [idx], "sum": list(v), "centroid": list(v)})
        else:
            best["members"].append(idx)
            best["sum"] = [x + y for x, y in zip(best["sum"], v)]
            n = math.sqrt(sum(x * x for x in best["sum"])) or 1.0
            best["centroid"] = [x / n for x in best["sum"]]
    return clusters


ATTR = [
    (re.compile(r"\baccording to (?:the |a )?((?:[A-Z][\w.'&-]*\s?){1,6})"), "according to {}"),
    (re.compile(r"\b((?:[A-Z][\w.'&-]*\s?){1,6})(?:said|says|announced|confirmed) in a statement"), "statement by {}"),
    (re.compile(r"\b(?:told|reported by) (?:the )?(Associated Press|AP|Reuters|AFP|Bloomberg|Axios|CNN|Fox News)\b"), "via {}"),
    (re.compile(r"\((AP|AFP|Reuters)\)"), "wire {}"),
    (re.compile(r"\b(Associated Press|Reuters|Agence France-Presse|AFP)\b"), "wire {}"),
    (re.compile(r"\b(?:the )?(White House|Pentagon|State Department|Justice Department|Kremlin|governor's office|mayor's office)\b (?:said|says)"), "statement by {}"),
]


def attribution(text):
    hits = []
    for rx, fmt in ATTR:
        for m in rx.finditer(text):
            name = re.sub(r"\s+", " ", m.group(1)).strip(" .,")
            if name and len(name) < 60:
                hits.append(fmt.format(name))
    return sorted(set(hits))[:4]


def shingles(text, n=8):
    w = re.findall(r"[a-z0-9']+", text.lower())
    return {" ".join(w[k:k + n]) for k in range(max(0, len(w) - n + 1))}


# Opinion pieces show how an outlet frames a story; they never support a fact (osint-digest 0011).
OPINION_URL = re.compile(r"/(?:op-?eds?|opinions?|commentisfree|editorials?)/", re.I)


def is_opinion(link):
    return bool(OPINION_URL.search(urllib.parse.urlsplit(link or "").path))


# Story section by subject, not only by which feed carried it (osint-digest 0011).
US_SUBJECT = re.compile(
    r"\b(?:Senate|Senators?|House (?:Republicans|Democrats|GOP|Speaker|passes|votes)|Congress(?:ional)?|Capitol Hill|"
    r"White House|Supreme Court|federal (?:judge|court|agency|workers)|appeals court|Justice Department|Homeland Security|"
    r"Pentagon|FBI|IRS|Federal Reserve|government shutdown|stopgap|Medicaid|Medicare|GOP|governor|midterms?)\b")
FOREIGN_SUBJECT = re.compile(
    r"\b(?:Ukrain\w*|Russia\w*|Kyiv|Kremlin|China|Chinese|Beijing|Taiwan\w*|Iran\w*|Tehran|Hormuz|Israel\w*|Gaza\w*|"
    r"Palestin\w*|Lebanon|Lebanese|Syria\w*|Yemen\w*|Houthi\w*|Saudi|Iraq\w*|Afghan\w*|Pakistan\w*|India|Indian|Japan\w*|"
    r"Korea\w*|Europe\w*|EU|NATO|Britain|British|UK|France|French|German\w*|Italy|Italian|Spain|Spanish|Poland|Polish|"
    r"Hungar\w*|Turkey|Turkish|Sudan\w*|Congo\w*|Nigeria\w*|Ethiopia\w*|Somali\w*|Kenya\w*|South Africa\w*|Egypt\w*|"
    r"Mexic\w*|Canad\w*|Brazil\w*|Argentin\w*|Venezuela\w*|Colombia\w*|Cuba\w*|Haiti\w*|Australia\w*|"
    r"Philippines|Myanmar|Thailand|Vietnam\w*|Indonesia\w*)\b")


def is_world(members, watched):
    """The feed majority decides, unless the text says otherwise: no member names a foreign subject and
    at least half are about US institutions (US), or most headlines are foreign and no member mentions
    a US institution (world)."""
    n = len(members)
    texts = [f"{m['title']}. {m.get('summary', '')}" for m in members]
    domestic = sum(1 for t in texts if US_SUBJECT.search(t))
    nworld = sum(1 for m in members if m["section"] == "world")
    if not any(FOREIGN_SUBJECT.search(m["title"]) for m in members) and domestic * 2 >= n:
        return False
    if not domestic and sum(1 for m in members if FOREIGN_SUBJECT.search(m["title"])) * 2 > n:
        return True
    return nworld > n / 2 or (watched and nworld > 0)


def judge(articles, think):
    ids, lines = {}, []
    for k, a in enumerate(articles, 1):
        aid = f"A{k}"
        ids[aid] = a
        hint = (" [hints: " + "; ".join(a["hints"]) + "]") if a["hints"] else ""
        a["text"] = f"{a['title']}. {a['summary'][: S.get('judge_chars', 450)]}"  # what cited sentences are checked against
        kind = ", OPINION" if is_opinion(a.get("link")) else ""
        lines.append(f"[{aid}] ({a['bucket']}{kind}) {a['outlet']}: {a['text']}{hint}")
    system = LLM.agentlib.load_prompt(os.path.join(HERE, "AGENTS.md"))
    text, _usage = LLM.call_local(CFG, system, "Articles:\n" + "\n\n".join(lines), think)
    return json.loads(text[text.find("{"): text.rfind("}") + 1]), ids


STOP = {"the", "a", "an", "of", "to", "in", "on", "and", "for", "is", "was", "that", "with", "by"}


def words(s):
    return set(re.findall(r"[a-z0-9]+", s.lower())) - STOP


def overlap(a, b):
    wa, wb = words(a), words(b)
    return len(wa & wb) / (len(wa | wb) or 1)


def norm(s):
    return " ".join(re.findall(r"[a-z0-9]+", str(s).lower().replace("\u2019", "").replace("'", "")))


def stems(s):
    return {w[:5] for w in norm(s).split() if w not in STOP and len(w) > 2}


def cited(sentence, article, claim, framing):
    """True when the sentence is really in the article the model saw and, for a fact, is about the claim."""
    parts = [norm(p) for p in re.split(r"\.\.\.|\u2026", str(sentence or ""))]
    parts = [p for p in parts if p]
    hay = f" {norm(article.get('text', ''))} "
    if not parts or sum(len(p.split()) for p in parts) < 4 or any(f" {p} " not in hay for p in parts):
        return False
    if framing:
        return True
    want = stems(claim)
    return len(want & stems(sentence)) >= min(2, len(want))


def check_citations(claim, ids, stats):
    """Turn the model's cites (or legacy sources + quotes) into aligned sources/quotes, dropping every
    source whose sentence does not hold up (the audit's most common error was misattribution)."""
    cites = claim.pop("cites", None)
    if isinstance(cites, list):
        pairs = [(c.get("id"), c.get("sentence")) for c in cites if isinstance(c, dict)]
    else:
        src, q = claim.get("sources") or [], claim.get("quotes") or []
        pairs = [(s, q[k] if k < len(q) else "") for k, s in enumerate(src)]
    keep = {}
    for sid, sentence in pairs:
        if sid in ids and sid not in keep:
            if cited(sentence, ids[sid], claim.get("claim", ""), claim.get("tier") == "framing"):
                keep[sid] = sentence
            else:
                stats["rejected"] = stats.get("rejected", 0) + 1
    claim["sources"], claim["quotes"] = list(keep), list(keep.values())


# "A or B" in one claim usually means two sources said two different things.
EITHER_OR = re.compile(r"\bor\b", re.I)
IDIOM_OR = re.compile(r"\b(?:more or less|or more|or less|or so|whether or not|for or against|one or more)\b", re.I)


def merge(primary, check, ids, stats=None):
    stats = {} if stats is None else stats
    claims = (primary or check).get("claims", [])
    checked = check.get("claims", []) if (primary and check) else []
    out = []
    for c in claims:
        c["tier"] = str(c.get("tier", "")).lower()
        check_citations(c, ids, stats)
        if c["tier"] != "framing":
            facts = [(s, q) for s, q in zip(c["sources"], c["quotes"]) if not is_opinion(ids[s].get("link"))]
            c["sources"], c["quotes"] = [s for s, _ in facts], [q for _, q in facts]
        src = c["sources"]
        if not src:
            stats["dropped"] = stats.get("dropped", 0) + 1  # nothing left that supports it
            continue
        if c["tier"] == "corroborated":
            buckets = {ids[s]["bucket"] for s in src} - {"primary"}
            hint_sets = [{h for h in ids[s]["hints"] if h.startswith(("statement", "according", "wire", "via"))} for s in src]
            common = set.intersection(*hint_sets) if hint_sets and all(hint_sets) else set()
            if len(buckets) < 2:
                c["tier"], c["note"] = "unverified", "only one lean bucket among the sources"
            elif common:
                c["tier"], c["note"] = "unverified", "every source traces to " + sorted(common)[0]
            elif EITHER_OR.search(IDIOM_OR.sub("", str(c.get("claim", "")))):
                c["tier"], c["note"] = "unverified", "combines accounts that may differ"
        if c["tier"] == "corroborated" and checked:
            best = max(checked, key=lambda x: overlap(c.get("claim", ""), x.get("claim", "")))
            if overlap(c.get("claim", ""), best.get("claim", "")) >= 0.35 and str(best.get("tier", "")).lower() != "corroborated":
                c["tier"], c["note"] = "unverified", "reasoning and quick passes disagreed"
        out.append(c)
    return out


# Words too common in politics and government text to tie a story to a document.
GENERIC = set("""a about act action after against agency all also america american amid an and are as at be been bill
but by can congress could court day department director executive federal first for from government had has have he
her his house how in into is it its judge last law may more national new no not notice of office official officials
on or order other out over plan policy president presidential program public report resolution rule said say says
secretary security senate service she state states than that the their them they this to trump under united up us
use vote was washington we were what when which who will with would year years white court's administration
republican republicans democrat democrats democratic support relating providing provide certain purposes amend""".split())


def terms(s):
    """Distinctive words of a text: no generic government vocabulary, simple plurals folded."""
    out = set()
    for w in re.findall(r"[a-z0-9]+", str(s).lower().replace("\u2019s", "").replace("'s", "")):
        if len(w) < 3 or w in GENERIC or w.isdigit():
            continue
        if len(w) > 4 and w.endswith("s") and not w.endswith("ss"):
            w = w[:-1]
        if w not in GENERIC:
            out.add(w)
    return out


def related_docs(st, docs, dvec):
    """Primary documents for a story: close in embedding space AND sharing at least primary_min_terms
    distinctive words with the story (its headlines, or words two or more of its articles use).
    Nothing qualifying means no section (osint-digest 0011)."""
    seen = {}
    for m in st["members"]:
        for w in terms(f"{m['title']}. {m.get('summary', '')}"):
            seen[w] = seen.get(w, 0) + 1
    want = {w for w, n in seen.items() if n >= 2}
    for m in st["members"]:
        want |= terms(m["title"])
    need = S.get("primary_min_terms", 2)
    hits = []
    for d, v in zip(docs, dvec):
        sim = dot(v, st["centroid"])
        shared = want & terms(f"{d['title']}. {d.get('text', '')}")
        if sim >= S["primary_link_threshold"] and len(shared) >= need:
            hits.append((len(shared), sim, d))
    hits.sort(key=lambda h: (h[0], h[1]), reverse=True)
    return [h[2] for h in hits[:3]]


def primary_docs():
    docs = []
    y = (TODAY - dt.timedelta(days=1)).isoformat()
    base = "https://www.federalregister.gov/api/v1/documents.json?"
    for extra in ("conditions[type][]=PRESDOCU", "conditions[type][]=RULE&conditions[significant]=1"):
        q = f"per_page=40&order=newest&conditions[publication_date][gte]={y}&{extra}"
        q += "&fields[]=title&fields[]=type&fields[]=html_url&fields[]=abstract&fields[]=publication_date"
        try:
            data = json.loads(fetch(base + q, accept="application/json"))
            for d in data.get("results", []):
                docs.append({"src": "Federal Register", "title": d.get("title", ""), "url": d.get("html_url", ""),
                             "text": clean(d.get("abstract") or "")[:300], "kind": d.get("type", "")})
        except Exception as e:  # noqa: BLE001
            log(f"federal register query failed: {type(e).__name__}: {str(e)[:80]}")
    key = env_value("CONGRESS_API_KEY")
    if key:
        frm = (NOW - dt.timedelta(hours=S["window_hours"])).strftime("%Y-%m-%dT%H:%M:%SZ")
        q = urllib.parse.urlencode({"fromDateTime": frm, "sort": "updateDate desc", "limit": 250, "format": "json", "api_key": key})
        rx = re.compile(r"passed|became public law|signed by (the )?president|vetoed|presented to (the )?president|agreed to|cloture|failed of passage", re.I)
        try:
            data = json.loads(fetch("https://api.congress.gov/v3/bill?" + q, accept="application/json"))
            for b in data.get("bills", []):
                act = (b.get("latestAction") or {}).get("text", "")
                if rx.search(act):
                    btype = str(b.get("type", "")).lower()
                    kind = {"hr": "house-bill", "s": "senate-bill", "hres": "house-resolution", "sres": "senate-resolution",
                            "hjres": "house-joint-resolution", "sjres": "senate-joint-resolution",
                            "hconres": "house-concurrent-resolution", "sconres": "senate-concurrent-resolution"}.get(btype, "bill")
                    url = f"https://www.congress.gov/bill/{b.get('congress')}th-congress/{kind}/{b.get('number')}"
                    docs.append({"src": "Congress.gov", "title": f"{b.get('type', '')} {b.get('number', '')}: {b.get('title', '')}",
                                 "url": url, "text": act[:300], "kind": "bill action"})
        except Exception as e:  # noqa: BLE001
            log(f"congress.gov query failed: {type(e).__name__}")
    return docs


def main():
    items, health = collect()
    exc = re.compile(S.get("exclude_regex") or r"$^", re.I)
    news = [i for i in items if i["section"] != "primary"
            and not exc.search(i["title"]) and not (" | " in i["title"] and i["feed"].startswith("guardian"))]
    prim_feed = [i for i in items if i["section"] == "primary"]
    log(f"{len(news)} news items, {len(prim_feed)} primary items from {len(CONF['feeds'])} feeds")
    if len(news) < 10:
        log("too few items, no report")
        return 1
    for i in news:
        i["hints"] = attribution(f"{i['title']}. {i['summary']}")
    gpu_check("start")
    vecs = embed(["clustering: " + i["title"] + ". " + i["summary"][:400] for i in news])
    groups = cluster(vecs, S["cluster_threshold"], S.get("cluster_gap", 0.08))
    wl = CONF.get("watchlist") or []
    watch = re.compile(r"\b(" + "|".join(re.escape(w) for w in wl) + r")\b", re.I) if wl else None
    stories = []
    for g in groups:
        mem = [news[k] for k in g["members"]]
        outlets = {m["outlet"] for m in mem}
        buckets = {m["bucket"] for m in mem}
        watched = bool(watch and any(watch.search(m["title"] + " " + m["summary"]) for m in mem))
        world = is_world(mem, watched)
        need = S["world_min_outlets"] if world else S["us_min_outlets"]
        if (len(outlets) >= need and len(buckets) >= S["min_buckets"]) or (world and watched and len(outlets) >= 2):
            stories.append({"world": world, "watched": watched, "members": mem, "centroid": g["centroid"],
                            "score": (len(buckets), len(outlets))})
    us = sorted([s for s in stories if not s["world"]], key=lambda s: s["score"], reverse=True)[: S["max_us"]]
    wd = sorted([s for s in stories if s["world"]], key=lambda s: (s["watched"], s["score"]), reverse=True)[: S["max_world"]]
    log(f"{len(groups)} clusters; reporting {len(us)} US and {len(wd)} world stories")
    # X stage 1 (osint-digest 0007, osint-x-integration 0004): classify posts into reports/.x/ only; never judged.
    XS.dry_run(us + wd, CONF, os.path.join(HERE, "reports"), agentlib.env_value("X_BEARER_TOKEN"), TODAY.isoformat(), log)

    docs = primary_docs()
    docs += [{"src": i["outlet"], "title": i["title"], "url": i["link"], "text": i["summary"][:300], "kind": "release"} for i in prim_feed]
    dvec = embed(["clustering: " + d["title"] + ". " + d["text"] for d in docs]) if docs else []

    stats = {"reasoned": 0, "quick_only": 0, "failed": 0, "rejected": 0, "dropped": 0}
    for st in us + wd:
        gpu_check("before judging a story")
        by_outlet = {}
        newest = sorted(st["members"], key=lambda m: m["date"] or NOW, reverse=True)
        for m in sorted(newest, key=lambda m: is_opinion(m["link"])):  # news before opinion, newest first
            by_outlet.setdefault(m["outlet"], m)  # one article per outlet: one outlet never counts twice
        # balanced, compact input: up to N newest outlets per lean bucket (one article each)
        per_bucket = {}
        for a in by_outlet.values():
            per_bucket.setdefault(a["bucket"], []).append(a)
        arts = [a for b in sorted(per_bucket) for a in per_bucket[b][: S.get("per_bucket_judge", 2)]]
        sh = [shingles(a["summary"]) for a in arts]
        for ai in range(len(arts)):
            for bi in range(ai):
                inter = len(sh[ai] & sh[bi])
                if inter and inter / (len(sh[ai] | sh[bi]) or 1) > 0.3:
                    arts[ai]["hints"] = sorted(set(arts[ai]["hints"] + [f"near-duplicate text of A{bi + 1}"]))
        st["articles"] = arts
        prim = chk = ids = None
        think = S["think_budget"] if (time.monotonic() - T0) < S["deadline_minutes"] * 60 else 0
        if think:
            try:
                prim, ids = judge(arts, think)
            except Exception as e:  # noqa: BLE001
                log(f"reasoning pass failed ({str(e)[:70]}); using quick pass")
        try:
            chk, ids2 = judge(arts, 0)
            ids = ids or ids2
        except Exception as e:  # noqa: BLE001
            log(f"quick pass failed ({str(e)[:70]})")
        st["related"] = related_docs(st, docs, dvec)
        if prim is None and chk is None:
            st["claims"], st["headline"], st["mode"] = [], arts[0]["title"], "not judged"
            stats["failed"] += 1
            continue
        st["claims"] = merge(prim, chk or {}, ids, stats)
        st["ids"] = {k: {"outlet": v["outlet"], "bucket": v["bucket"], "link": v["link"]} for k, v in ids.items()}
        st["headline"] = (prim or chk).get("headline") or arts[0]["title"]
        st["mode"] = "reasoned + cross-checked" if (prim and chk) else ("reasoned" if prim else "quick pass only")
        stats["reasoned" if prim else "quick_only"] += 1
        log(f"judged: {st['headline'][:70]} ({st['mode']})")

    write_report(us, wd, docs, health, stats, len(news))
    return 0


def fmt_story(st):
    out = [f"### {st['headline']}"]
    arts = st.get("articles", [])
    lean = {}
    for a in arts:
        lean.setdefault(a["bucket"], []).append(a["outlet"])
    cov = "; ".join(f"{b}: {', '.join(v)}" for b, v in sorted(lean.items()))
    out.append(f"*Coverage ({len(arts)} outlets):* {cov}. *Judged:* {st.get('mode')}.")
    ids = st.get("ids") or {}

    def srcs(c):
        return ", ".join(f"[{ids[s]['outlet']}]({ids[s]['link']})" for s in c.get("sources", []) if s in ids)
    for key, label in [("corroborated", "Corroborated across outlets"), ("contested", "Contested"),
                       ("unverified", "Unverified"), ("framing", "Framing (how each side describes it)")]:
        rows = [c for c in st.get("claims", []) if c.get("tier") == key]
        if rows:
            out.append(f"**{label}**")
            for c in rows:
                note = f" _({c['note']})_" if c.get("note") else ""
                out.append(f"- {str(c.get('claim', '')).strip()} — {srcs(c)}{note}")
    if not st.get("claims"):
        why = "Not judged" if st.get("mode") == "not judged" else "No claim had a sentence that supports it"
        out.append(f"_{why}. Headlines:_ " + "; ".join(f"[{a['outlet']}]({a['link']})" for a in arts))
    if st.get("related"):
        out.append("*Related primary documents:* " + "; ".join(f"[{d['src']}: {d['title'][:90]}]({d['url']})" for d in st["related"]))
    return "\n".join(out)


def write_report(us, wd, docs, health, stats, nitems):
    ncorr = sum(1 for st in us + wd for c in st.get("claims", []) if c.get("tier") == "corroborated")
    lines = [f"# OSINT policy digest, {TODAY.isoformat()}", "",
             f"Verdict: {len(us)} US and {len(wd)} world stories, {ncorr} corroborated facts.", "", "## United States", ""]
    lines += [fmt_story(st) + "\n" for st in us] or ["_No US story met the coverage bar._", ""]
    lines += ["## World (trending)", ""]
    lines += [fmt_story(st) + "\n" for st in wd] or ["_No world story met the coverage bar._", ""]
    lines += ["## Primary documents (last ~24 h)", ""]
    for src in sorted({d["src"] for d in docs}):
        lines.append(f"**{src}**")
        lines += [f"- [{d['title'][:140]}]({d['url']})" + (f" — {d['text'][:160]}" if d["kind"] == "bill action" else "")
                  for d in docs if d["src"] == src][:15]
        lines.append("")
    lines += ["## Feed health", ""] + [f"- {n}: {s}" for n, s in health]
    secs = time.monotonic() - T0
    lines += ["", "---", f"Written by {CFG['LOCAL_LLM_MODEL']} (local) from {nitems} items in {secs / 60:.0f} min; "
              f"stories reasoned+checked {stats['reasoned']}, quick only {stats['quick_only']}, not judged {stats['failed']}; "
              f"citations rejected {stats['rejected']}, claims dropped for lack of support {stats['dropped']}."]
    os.makedirs(os.path.join(HERE, "reports", ".raw"), exist_ok=True)
    path = os.path.join(HERE, "reports", f"{TODAY.isoformat()}.md")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    raw = [{"headline": st.get("headline"), "world": st["world"], "mode": st.get("mode"),
            "claims": st.get("claims"), "ids": st.get("ids")} for st in us + wd]
    with open(os.path.join(HERE, "reports", ".raw", f"{TODAY.isoformat()}.json"), "w") as f:
        json.dump(raw, f, indent=1, default=str)
    log(f"wrote {path} ({len(us)} US, {len(wd)} world, {ncorr} corroborated, {secs / 60:.0f} min)")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OnCPU as e:
        log(f"STOP: {e}; no report (osint-digest 0008)")
        sys.exit(3)
