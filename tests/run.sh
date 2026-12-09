#!/bin/bash
# tests/run.sh -- offline checks for the agent box code. Runs anywhere with bash, python3, jq, flock
# and rsync-free stubs; touches no live system. Run before every deploy (deploy/build.sh runs it).
set -uo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok   $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
check(){ local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

echo "== syntax"
while IFS= read -r f; do
    if [[ "$f" == *.py ]] || head -1 "$f" | grep -q python; then check "py  ${f#$ROOT/}" python3 -m py_compile "$f"
    else check "sh  ${f#$ROOT/}" bash -n "$f"; fi
done < <(find "$ROOT" -path "$ROOT/tests" -prune -o -path "$ROOT/.git" -prune -o -name __pycache__ -prune -o -type f \
          \( -name '*.sh' -o -name '*.py' -o -path '*/bin/*' \) -print | sort)
find "$ROOT" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null

echo "== registry"
check "bin/agents check" python3 "$ROOT/bin/agents" check
check "crontab renders one line per agent" bash -c \
  "[ \$(python3 '$ROOT/bin/agents' crontab | grep -c run.sh) -eq \$(python3 '$ROOT/bin/agents' list | wc -l) ]"

for t in "$ROOT"/tests/test_*; do
    echo "== $(basename "$t")"
    out=$(bash "$t" "$ROOT" 2>&1); rc=$?
    while IFS= read -r l; do case "$l" in ok*) ok "${l#ok }";; FAIL*) bad "${l#FAIL }";; *) [ -n "$l" ] && echo "       $l";; esac; done <<<"$out"
    [ "$rc" -eq 0 ] || bad "$(basename "$t") exited $rc"
done
echo "== $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
