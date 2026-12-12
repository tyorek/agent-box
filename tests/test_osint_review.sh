#!/bin/bash
# osint-digest 0011: the five digest-review fixes and per-source citations. Offline.
. "$(dirname "$0")/lib.sh"
out=$(python3 - "$AGENTS_DIR/osint-digest" "$AGENTS_DIR/osint-audit" <<'PY'
import json, sys
sys.path[:0] = sys.argv[1:3]
import osint as O, audit as A
r = {}

def story(*titles, section="us"):
    return {"centroid": [1.0], "members": [{"title": t, "summary": "", "section": section} for t in titles]}
# every document is "close" in embedding space, as in the reviewed run
docs = [{"title": "HR 11270: Farm Bill Act of 2026", "text": "Passed the House. A bill to provide for agriculture programs."},
        {"title": "S 77: Stopgap appropriations to avert a shutdown", "text": "Continuing appropriations passed the Senate."},
        {"title": "HJRES 9: Removal of armed forces from hostilities in Venezuela", "text": "War Powers resolution."}]
vec = [[1.0]] * len(docs)
rel = lambda *t: [d["title"].split(":")[0] for d in O.related_docs(story(*t), docs, vec)]
r["kelly"] = rel("Judge rules for Sen. Kelly in Pentagon case", "Court sides with Kelly against Hegseth")
r["tps"] = rel("Supreme Court stays ruling on Venezuela TPS", "Justices let administration end Venezuela protections")
r["nvidia"] = rel("Nvidia wins approval to sell chips", "Nvidia chip sales cleared")
r["stopgap"] = rel("Senate passes stopgap to avert shutdown", "Stopgap funding clears Senate, shutdown averted")

world = story("Senate passes stopgap to avert government shutdown", "Stopgap clears Senate hours before shutdown",
              "Senate sends stopgap to House", section="world")["members"]
r["stopgap_us"] = O.is_world(world, False)
r["foreign_us_feed"] = O.is_world(story("Kyiv hit by Russian strikes", "Ukraine reports strikes")["members"], False)
r["world_stays"] = O.is_world(story("Kyiv hit by Russian strikes", "White House reacts to Ukraine strikes", section="world")["members"], False)

def art(bucket, text, link="https://x.test/news/a", outlet="o"):
    return {"bucket": bucket, "outlet": outlet, "link": link, "text": text, "hints": []}
ids = {"A1": art("left", "Ukraine says commanders were killed in the strike near Kyiv."),
       "A2": art("right", "A top general was killed in the strike near Kyiv, officials said."),
       "A3": art("right", "Eisenkot will be the new prime minister after the vote.", "https://www.washingtonexaminer.com/op-eds/1/x"),
       "A4": art("left", "Eisenkot is set to be the new prime minister after the vote.")}
def run(tier, claim, *cites):
    c = {"claim": claim, "tier": tier, "cites": [{"id": i, "sentence": s} for i, s in cites]}
    st = {}
    out = O.merge({"claims": [c]}, {}, ids, st)
    return [out[0]["tier"], out[0]["sources"], out[0].get("note", ""), st] if out else ["dropped", [], "", st]
both = [("A1", "commanders were killed in the strike near Kyiv"), ("A2", "A top general was killed in the strike near Kyiv")]
r["either_or"] = run("corroborated", "Commanders or a top general were killed near Kyiv", *both)[:3]
r["one_account"] = run("corroborated", "People were killed in a strike near Kyiv", *both)[:2]
eis = [("A3", "Eisenkot will be the new prime minister"), ("A4", "Eisenkot is set to be the new prime minister")]
r["oped_fact"] = run("corroborated", "Eisenkot will be the new prime minister", *eis)[:3]
r["oped_only"] = run("unverified", "Eisenkot will be the new prime minister", eis[0])[0]
r["oped_framing"] = run("framing", "One side calls Eisenkot new prime minister, the other says set to be", *eis)[1]
r["opinion_urls"] = [O.is_opinion(u) for u in ("https://a.test/opinion/x", "https://a.test/op-eds/x", "https://a.test/news/opinion-poll")]
r["invented"] = run("corroborated", "A general was killed near Kyiv", ("A1", "a general was killed near Kyiv today"), both[1])[1:]
r["unrelated"] = run("unverified", "Russia denies any role in the attack", ("A1", "commanders were killed in the strike"))[0]
r["no_cite"] = O.merge({"claims": [{"claim": "x y z", "tier": "unverified", "sources": ["A1"]}]}, {}, ids)

st = {"headline": "H", "ids": {"A1": {"outlet": "NPR", "link": "u1"}, "A2": {"outlet": "Fox", "link": "u2"}},
      "claims": [{"claim": "c", "tier": "unverified", "sources": ["A1", "A2"]}], "mode": "reasoned"}
r["labels"] = ["**Unverified**" in O.fmt_story(dict(st, articles=[])), "**Unverified**" in "\n".join(A.render_claims(st, "-"))]
print(json.dumps(r))
PY
)
j() { python3 -c "import json,sys; r=json.loads(sys.argv[1]); print(eval(sys.argv[2]))" "$out" "$1"; }
is() { expect "$1" "[ \"\$(j '$2')\" = \"$3\" ]"; }
is "1: Kelly, TPS and Nvidia stories get no unrelated primary document" 'r["kelly"], r["tps"], r["nvidia"]' "([], [], [])"
is "1: a story still links the document that shares its subject" 'r["stopgap"]' "['S 77']"
is "2: a US story carried by world feeds is filed under US" 'r["stopgap_us"]' "False"
is "2: a foreign story in US feeds is filed under World; a foreign story stays there" 'r["foreign_us_feed"], r["world_stays"]' "(True, True)"
is "3: 'A or B' is not corroborated" 'r["either_or"]' "['unverified', ['A1', 'A2'], 'combines accounts that may differ']"
is "3: one shared account stays corroborated" 'r["one_account"]' "['corroborated', ['A1', 'A2']]"
is "4: an op-ed does not corroborate a fact" 'r["oped_fact"]' "['unverified', ['A4'], 'only one lean bucket among the sources']"
is "4: an op-ed alone supports no fact" 'r["oped_only"]' "dropped"
is "4: an op-ed still counts toward framing" 'r["oped_framing"]' "['A3', 'A4']"
is "4: opinion URLs recognised by path segment" 'r["opinion_urls"]' "[True, True, False]"
is "5: both renderers say Unverified, not Single-source" 'r["labels"]' "[True, True]"
is "cite: a sentence not in the article drops that source" 'r["invented"][0], r["invented"][2]' "(['A2'], {'rejected': 1})"
is "cite: a real sentence about something else drops the claim" 'r["unrelated"]' "dropped"
is "cite: a source with no sentence is dropped" 'r["no_cite"]' "[]"
