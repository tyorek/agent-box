#!/bin/bash
# Prompts: every AGENTS.md resolves its @imports, the shared rules reach the local model, and sizes stay small.
. "$(dirname "$0")/lib.sh"
python3 - "$AGENTS_DIR" > "$T/p.out" <<'PY'
import glob, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "lib")); import agentlib
common = open(os.path.join(sys.argv[1], "lib/prompts/common.md")).read()
for p in sorted(glob.glob(os.path.join(sys.argv[1], "**/AGENTS.md"), recursive=True)):
    rel = os.path.relpath(p, sys.argv[1])
    if rel == "AGENTS.md": continue
    raw = open(p).read(); full = agentlib.load_prompt(p)
    imports = [l for l in raw.splitlines() if l.startswith("@")]
    ok_imports = all(common.strip() in full for _ in imports) and not any(l.startswith("@") for l in full.splitlines())
    print(f"{rel}\t{len(raw)}\t{len(full)}\t{'imports-ok' if ok_imports else 'IMPORT-FAIL'}\t{'common' if imports else 'standalone'}")
PY
while IFS=$'\t' read -r rel raw full imp kind; do
    expect "$rel resolves its imports ($full chars sent)" "[ '$imp' = imports-ok ]"
    # osint-audit is the auditor's prompt (the auditor of the local model), not sent to the local model
    [ "$rel" = osint-audit/AGENTS.md ] || expect "$rel stays under 5000 chars" "[ $full -le 5000 ]"
done < "$T/p.out"
for a in wazuh-triage mikrotik-audit attack-stories daily-digest supervisor; do
    expect "$a uses the shared rules" "grep -q \"^$a/AGENTS.md.*common\$\" '$T/p.out'"
done
expect "no prompt repeats the shared untrusted-data section" "! grep -rl '## Untrusted data warning' '$AGENTS_DIR' --include=AGENTS.md"
expect "chat page validates Mermaid before rendering and suppresses the error graphic" "grep -q 'suppressErrorRendering:true' '$AGENTS_DIR/supervisor/server.py' && grep -q 'await mermaid.parse(' '$AGENTS_DIR/supervisor/server.py'"
expect "supervisor prompt keeps a valid Mermaid example" "grep -q '^flowchart LR' '$AGENTS_DIR/supervisor/AGENTS.md'"
