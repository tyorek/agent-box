#!/bin/bash
# attack-stories annotates high/critical stories with /isaac's verdict per external-local pair (lab-automation-plan 0034).
. "$(dirname "$0")/lib.sh"
cd "$AGENTS_DIR/attack-stories"
out=$(ISAAC_FINDINGS=/dev/null python3 -I - <<'PY'
import importlib.util as u, sys
sys.path.insert(0, "../lib")
sp = u.spec_from_file_location("stories", "stories.py"); m = u.module_from_spec(sp); sp.loader.exec_module(m)
st = [{"severity": "high", "entities": ["128.199.182.55", "10.20.0.7", "bob"], "last": "2026-12-18T17:00:00+00:00"},
      {"severity": "low", "entities": ["128.199.182.55", "10.20.0.7"], "last": "2026-12-18T17:00:00+00:00"},
      {"severity": "critical", "entities": ["10.20.0.7"], "last": "2026-12-18T17:00:00+00:00"}]
m.annotate_isaac(st)
print(len(st[0].get("isaac", [])), st[0]["isaac"][0]["verdict"] if st[0].get("isaac") else "-", "isaac" in st[1], "isaac" in st[2])
PY
)
expect "high story with an external and a local address gets one verdict" "[ \"\$out\" = \"1 Can't tell False False\" ]"
