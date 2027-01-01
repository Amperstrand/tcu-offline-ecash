#!/usr/bin/env bash
# The reproducible qualification command (zero model calls, no network except
# the loopback mint). Needs: python3 + `cryptography`, swtpm, tpm2-tools 5.8,
# unshare (user namespaces). Without them the dependent cases report BLOCKED
# with the reason instead of silently passing.
#
#   scripts/mint-up.sh &            # or: tmux new -d -s mint scripts/mint-up.sh
#   scripts/run.sh                  # writes evidence/results/<utc>/qualification.json
set -euo pipefail
cd "$(dirname "$0")/.."
export TCU_MINT_URL="${TCU_MINT_URL:-http://127.0.0.1:3338}"
export TCU_SCRATCH="${TCU_SCRATCH:-$HOME/.cache/tcu-offline-ecash/tests}"   # keep it SHORT: swtpm unix sockets
mkdir -p "$TCU_SCRATCH"
exec python3 -m tcu_ecash.qual "$@"
