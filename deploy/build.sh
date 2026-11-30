#!/bin/bash
# deploy/build.sh -- package the committed tree for CT 107. Refuses a dirty tree or failing tests,
# so what gets deployed is always a commit you can name and diff.
#   deploy/build.sh            -> build/agents-<commit>.tgz (+ .sha256)
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"; cd "$ROOT"
[ -z "$(git status --porcelain)" ] || { echo "refusing: uncommitted changes (commit first)"; exit 1; }
bash tests/run.sh >/dev/null || { echo "refusing: tests/run.sh failed"; exit 1; }
rev=$(git rev-parse --short HEAD); mkdir -p build
git archive --format=tar --prefix="agents-$rev/" HEAD | gzip -9 > "build/agents-$rev.tgz"
sha256sum "build/agents-$rev.tgz" | sed "s#build/##" > "build/agents-$rev.tgz.sha256"
echo "built build/agents-$rev.tgz ($(stat -c %s "build/agents-$rev.tgz") bytes)"
echo "next: copy it to CT 107 /root/ (scp to pve, then: pct push 107 agents-$rev.tgz /root/agents-$rev.tgz)"
echo "      then on CT 107:  bash /root/install.sh /root/agents-$rev.tgz          (dry run)"
echo "                       bash /root/install.sh /root/agents-$rev.tgz --apply"
