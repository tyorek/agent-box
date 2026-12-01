#!/bin/bash
# attack-stories report (2026-12-01): facts come from code, each story is judged alone with --check-facts, the verdict
# line is assembled from per-story verdicts, a withheld judgement keeps the facts, and paging needs a flagged high story.
. "$(dirname "$0")/lib.sh"
cat > "$T/stubs/llm-report" <<'SH'
#!/bin/bash
args="$*"; while [ $# -gt 0 ]; do case "$1" in --input) i="$2"; shift;; --report) r="$2"; shift;; esac; shift; done
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["story"]["id"])' "$i")
echo "$id LLM_MODE=${LLM_MODE:-auto} args=$args ids=$(grep -o '"id": "[0-9a-f]*"' "$i" | sort -u | tr '\n' ' ')" >> "$STUBLOG"
case "$id" in
  aaaaaaaaa1) printf 'Needs attention: token abuse on the desktop\n\n**What happened** x\n\n---\n_Written by stub (local, fact-checked)_\n' > "$r";;
  bbbbbbbbb2) printf 'Nothing actionable\n\n**What happened** scanner, all blocked\n\n---\n_Written by stub_\n' > "$r";;
  *) exit 1;;
esac
SH
chmod +x "$T/stubs/llm-report"; export STUBLOG="$T/stub.log"
python3 - "$AGENTS_DIR" "$T/stubs/llm-report" > "$T/as.out" 2>&1 <<'PY'
import datetime as dt, os, sys
sys.path.insert(0, sys.argv[1] + "/attack-stories"); import stories as S
S.CFG["llm_report"] = sys.argv[2]; S.CFG["llm_think"] = 0
def t(name, cond): print(("ok " if cond else "FAIL ") + name)
def story(i, sev, tactics, blocked=False):
    return {"id": i, "severity": sev, "tactics": tactics, "max_level": 8, "events": 3, "new_events": 3, "span": "Nov 30 07:15 CST",
            "new_span": "Nov 30 07:15 CST", "entities": ["host:desktop-01"], "techniques": ["T1134.001"], "rules": ["101000"],
            "all_blocked": blocked, "sources": ["wazuh"],
            "timeline": [{"ts": "2026-11-30T13:15:20Z", "src": "wazuh", "rule": "101000", "level": 8, "desc": "Sigma: Potential Access Token Abuse | x",
                          "techniques": ["T1134.001"], "entities": [], "outcome": "", "new": True}]}
hi, med, fail = story("aaaaaaaaa1", "critical", ["Privilege Escalation", "Credential Access"]), story("bbbbbbbbb2", "medium", ["Reconnaissance"], True), story("ccccccccc3", "high", ["Discovery"])
now = dt.datetime(2026, 11, 30, 19, 17, tzinfo=S.TZ)
report, verdict, flagged = S.write_report([hi, fail, med], now, judge_blocked=True)
txt = open(report).read(); log = open(os.environ["STUBLOG"]).read().splitlines()
t("each story is judged in its own call, seeing only its own id", len(log) == 3 and all(l.split()[0] in l.split("ids=")[1] and l.split("ids=")[1].count('"id"') == 1 for l in log))
t("every call has --check-facts", all("--check-facts" in l for l in log))
t("medium runs local-only, high and critical may escalate", "bbbbbbbbb2 LLM_MODE=local" in txt + "\n".join(log) and "aaaaaaaaa1 LLM_MODE=auto" in "\n".join(log))
t("verdict line built from per-story verdicts, failed high story counted", verdict.startswith("Needs attention: aaaaaaaaa1 (Nov 30 07:15 CST): token abuse on the desktop; ccccccccc3") and "bbbbbbbbb2" not in verdict)
t("verdict line is the report's first line after the title", txt.splitlines()[2] == verdict)
t("facts come from the data: id, severity, tactic chain, flags", "## aaaaaaaaa1: critical, Privilege Escalation -> Credential Access" in txt and "all attempts blocked" in txt)
t("event table escapes pipes and shows CST time", "| 07:15 | wazuh | 101000 | 8 | Sigma: Potential Access Token Abuse \\| x |" in txt)
t("a failed judgement is withheld, facts kept", "## ccccccccc3: high" in txt and "No model judgement" in txt)
t("model footer kept per story", "_Written by stub (local, fact-checked)_" in txt)
t("flagged = the critical and the failed high story", [s["id"] for s in flagged] == ["aaaaaaaaa1", "ccccccccc3"])
_, v2, f2 = S.assemble(now, [(med, "Nothing actionable", "", "")])
t("nothing flagged -> 'Nothing actionable', no pager", v2 == "Nothing actionable" and f2 == [])
_, v3, f3 = S.assemble(now, [(story("ddddddddd4", "medium", ["Discovery"]), "Needs attention: odd", "", "")])
t("a flagged medium story is reported but would not page", v3.startswith("Needs attention") and not any(S.SEV_RANK[s["severity"]] >= S.SEV_RANK["high"] for s in f3))
S.CFG["max_stories_in_report"] = 1; open(os.environ["STUBLOG"], "w").close()
r4, _, _ = S.write_report([hi, med], now, judge_blocked=True)
t("over the cap: listed facts-only, not judged", "Not judged this run" in open(r4).read() and len(open(os.environ["STUBLOG"]).read().splitlines()) == 1)
S.CFG["max_stories_in_report"] = 12; open(os.environ["STUBLOG"], "w").close()
r5, v5, f5 = S.write_report([med], now)
t5 = open(r5).read()
t("an all-blocked story is not judged, does not flag, and is listed", open(os.environ["STUBLOG"]).read() == "" and v5 == "Nothing actionable" and "## Blocked only (not judged)" in t5 and "- bbbbbbbbb2: medium" in t5)
r6, v6, _ = S.write_report([med], now, judge_blocked=True)
t("judge_blocked turns judging back on", "bbbbbbbbb2" in open(os.environ["STUBLOG"]).read() and "Blocked only" not in open(r6).read())
PY
cat "$T/as.out"
