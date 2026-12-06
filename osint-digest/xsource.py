"""X (Twitter) posts as classed evidence for osint-digest (osint-digest 0007, osint-x-integration 0001-0004).

Stage 1 of the rollout (0004): behind feeds.json `x.enabled`, a dry run that fetches and classifies posts for each
kept story and writes what it *would* add to reports/.x/YYYY-MM-DD.json. It never touches the judge or the report.
`enforce()` holds the code-side tier rules for stage 2 (judge integration), tested but not wired in yet.

Classes (0001), set only by the allowlist in feeds.json:
  primary  - the actor at the centre of a story: confirms THAT they said it, never counts as a lean side
  reporter - mapped to an outlet and its bucket: counts once in that bucket, merged with the outlet's article
  signal   - everyone else: attention and timing only, can never raise a claim's tier
X text is untrusted input (0003): control characters stripped, length capped, passed only as quoted data.
Cost (0002): pay-per-use; a hard post cap per run here, a spending cap in the X console. Any API refusal means
"X unavailable" and the digest still runs. X_BEARER_TOKEN lives only in agent.env and is never logged.
"""
import datetime as dt
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.x.com/2"
STOP = set("the a an and or of to in on for with at by from as is are was were be after over amid says said new us "
           "will would could about into than its his her their this that what who how why".split())
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]")


class XUnavailable(Exception):
    pass


def settings(conf):
    x = dict(conf.get("x") or {})
    x.setdefault("enabled", False)
    x.setdefault("dry_run", True)
    x.setdefault("max_posts_per_run", 200)
    x.setdefault("per_story_max", 15)
    x.setdefault("signal_per_story", 3)
    x.setdefault("lookback_hours", 26)
    x.setdefault("text_max", 400)
    x.setdefault("accounts", [])
    return x


def clean_text(s, limit):
    s = _CTRL.sub("", str(s or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def classify(username, accounts):
    """(class, outlet, bucket) for a handle; anything not on the allowlist is signal."""
    u = (username or "").lstrip("@").lower()
    for a in accounts:
        if str(a.get("handle", "")).lstrip("@").lower() == u:
            c = a.get("class")
            if c == "reporter" and a.get("outlet") and a.get("bucket") in ("left", "center", "right"):
                return "reporter", a["outlet"], a["bucket"]
            if c == "primary":
                return "primary", None, None
    return "signal", None, None


def story_query(titles, max_terms=3):
    """Key entities of a story from its outlet headlines: the most shared capitalised words or numbers."""
    count = {}
    for t in titles:
        seen = set()
        for w in re.findall(r"\b([A-Z][\w'-]{2,}|H\.?R\.? ?\d+|S\. ?\d+|\d{3,})\b", t or ""):
            k = w.strip("'").lower()
            if k in STOP or k in seen:
                continue
            seen.add(k)
            count[k] = count.get(k, 0) + 1
    terms = [w for w, n in sorted(count.items(), key=lambda kv: (-kv[1], kv[0])) if n >= 2][:max_terms]
    if len(terms) < 2:
        return None
    return " ".join(f'"{t}"' if " " in t else t for t in terms) + " -is:retweet -is:reply lang:en"


class Client:
    def __init__(self, token, budget, opener=None):
        self.token, self.budget, self.used = token, budget, 0
        self.open = opener or urllib.request.urlopen

    def get(self, path, params):
        if not self.token:
            raise XUnavailable("X_BEARER_TOKEN not set")
        url = f"{API}{path}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token}", "User-Agent": "osint-digest/1.0"})
        try:
            with self.open(req, timeout=20) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:   # 401/403 auth, 402/429 spending cap or rate: X unavailable
            raise XUnavailable(f"X API HTTP {e.code}") from None
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise XUnavailable(f"X API unreachable ({type(e).__name__})") from None

    def search(self, query, start, limit):
        limit = min(limit, self.budget - self.used)
        if limit < 10:      # the API's minimum page; the run's cap is reached
            return []
        d = self.get("/tweets/search/recent", {
            "query": query, "start_time": start, "max_results": max(10, min(100, limit)),
            "tweet.fields": "created_at,author_id,lang,public_metrics", "expansions": "author_id",
            "user.fields": "username,verified"})
        posts = d.get("data") or []
        self.used += len(posts)
        users = {u["id"]: u for u in (d.get("includes") or {}).get("users", [])}
        return [dict(p, username=(users.get(p.get("author_id")) or {}).get("username", "")) for p in posts]


def gather(stories, x, client, now=None):
    """Per story: allowlisted posts first, then at most signal_per_story others. Returns (per_story, notes)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    start = (now - dt.timedelta(hours=x["lookback_hours"])).strftime("%Y-%m-%dT%H:%M:%SZ")
    out, notes = [], []
    for st in stories:
        q = story_query([m.get("title") for m in st.get("members", [])])
        row = {"headline_hint": (st.get("members") or [{}])[0].get("title", ""), "query": q, "posts": []}
        if q:
            try:
                raw = client.search(q, start, x["per_story_max"] * 2)
            except XUnavailable as e:
                notes.append(f"X unavailable: {e}")
                out.append(row)
                break
            ranked, nsig = [], 0
            for p in raw:
                cls, outlet, bucket = classify(p.get("username"), x["accounts"])
                ranked.append((0 if cls != "signal" else 1, cls, outlet, bucket, p))
            for _, cls, outlet, bucket, p in sorted(ranked, key=lambda r: r[0]):
                if len(row["posts"]) >= x["per_story_max"]:
                    break
                if cls == "signal":
                    if nsig >= x["signal_per_story"]:
                        continue
                    nsig += 1
                row["posts"].append({"class": cls, "outlet": outlet, "bucket": bucket, "username": p.get("username"),
                                     "created_at": p.get("created_at"), "id": p.get("id"),
                                     "url": f"https://x.com/{p.get('username') or 'i'}/status/{p.get('id')}",
                                     "text": clean_text(p.get("text"), x["text_max"])})
        out.append(row)
    return out, notes


def dry_run(stories, conf, reports_dir, token, today, log, opener=None):
    """Stage 1: classify and record only. Never raises; returns the side-file path or None."""
    x = settings(conf)
    if not x["enabled"]:
        return None
    client = Client(token, x["max_posts_per_run"], opener)
    try:
        rows, notes = gather(stories, x, client)
    except Exception as e:  # noqa: BLE001 -- X must never stop the digest
        rows, notes = [], [f"X dry run failed: {type(e).__name__}"]
    d = os.path.join(reports_dir, ".x")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f"{today}.json")
    counts = {}
    for r in rows:
        for p in r["posts"]:
            counts[p["class"]] = counts.get(p["class"], 0) + 1
    with open(path, "w") as f:
        json.dump({"mode": "dry_run", "posts_read": client.used, "est_cost_usd": round(client.used * 0.005, 3),
                   "counts": counts, "notes": notes, "stories": rows}, f, indent=1)
    log(f"X dry run: {client.used} posts read (~${client.used * 0.005:.2f}), {counts or 'none kept'}"
        + (f"; {notes[0]}" if notes else "") + f" -> {path}")
    return path


def enforce(claim, sources):
    """Stage 2 code checks (0001): `sources` maps source ids to {"x_class", "outlet", "bucket"} (articles have no
    x_class). Signal posts are dropped from support; a reporter post merges with its outlet's article; primary posts
    never count as a bucket. A claim left with no independent bucket support beyond X is forced to unverified."""
    kept, outlets_seen = [], set()
    for sid in claim.get("sources", []):
        s = sources.get(sid) or {}
        if s.get("x_class") == "signal":
            continue
        key = s.get("outlet") or sid
        if s.get("x_class") == "reporter" and key in outlets_seen:
            continue
        outlets_seen.add(key)
        kept.append(sid)
    claim = dict(claim, sources=kept)
    buckets = {(sources.get(s) or {}).get("bucket") for s in kept
               if (sources.get(s) or {}).get("x_class") != "primary"} - {None, "primary"}
    if not [s for s in kept if (sources.get(s) or {}).get("x_class") != "primary"]:
        claim["tier"] = "unverified"
    elif claim.get("tier") == "corroborated" and len(buckets) < 2:
        claim["tier"] = "unverified"
    return claim
