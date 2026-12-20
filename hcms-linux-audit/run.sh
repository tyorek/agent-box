#!/bin/bash
# hcms-linux-audit: explain pending HCMS baselines of this group (lib/config-audit.sh). Learn-only.
set -euo pipefail
GROUP=linux
. "$(dirname "$(readlink -f "$0")")/../lib/config-audit.sh"
