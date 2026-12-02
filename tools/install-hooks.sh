#!/usr/bin/env bash
# Use the repo's hooks (tools/hooks/): pre-commit runs tools/leakscan.py and tools/sitevals.py check.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git config core.hooksPath tools/hooks
echo "hooks installed (core.hooksPath=tools/hooks)"
