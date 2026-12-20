#!/bin/bash
# hcms-dc-audit: explain pending HCMS baselines of this group (lib/config-audit.sh). Learn-only.
set -euo pipefail
GROUP=dc
. "$(dirname "$(readlink -f "$0")")/../lib/config-audit.sh"
