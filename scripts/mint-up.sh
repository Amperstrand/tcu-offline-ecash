#!/usr/bin/env bash
# Start the local Cashu mint the qualification runs against:
#   cashubtc/nutshell 0.22.1 (latest stable release, 2026-11-03), FakeWallet backend,
#   loopback only, synthetic seed, no input fees. FakeWallet is NOT real Lightning
#   settlement: nothing here is a regtest / bitcoind / cln proof.
#
# Amperstrand does not push to or communicate with upstream projects: it forks and
# dogfoods on its own fork. This installs from the Amperstrand fork, pinned to the
# commit of release 0.22.1 (3ab0137b0c6b214cecc2f883be606a668ae74e60, upstream tag
# 0.22.1). The fork's main has its own commits and was not force-synced; the release
# commit is fetchable from the fork, its tag is not, hence the SHA and the bypass.
#
# Why not `pip install cashu`: 0.21.0 and 0.22.1 pin breez-sdk-spark to ranges
# (<0.18.0, <0.22.0) that PyPI no longer serves, so the newest stable releases do
# not resolve from PyPI as published and a resolver silently backtracks to 0.20.x.
set -euo pipefail
DIR="${TCU_MINT_DIR:-$HOME/.cache/tcu-offline-ecash/mint}"
PORT="${TCU_MINT_PORT:-3338}"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR"
cd "$DIR"
if [ ! -x .venv/bin/mint ]; then
  uv venv --python 3.12 .venv
  POETRY_DYNAMIC_VERSIONING_BYPASS=0.22.1 uv pip install --python .venv/bin/python --no-deps \
      'cashu @ git+https://github.com/Amperstrand/nutshell@3ab0137b0c6b214cecc2f883be606a668ae74e60'
  uv pip install --python .venv/bin/python -r "$HERE/mint-requirements.txt"
  uv pip install --python .venv/bin/python breez-sdk-spark 'limits<4' 'marshmallow<4'
fi
exec env MINT_RATE_LIMIT=false MINT_INPUT_FEE_PPK=0 \
  MINT_FAKEWALLET_DELAY_INCOMING_PAYMENT=0 MINT_FAKEWALLET_DELAY_OUTGOING_PAYMENT=0 \
  MINT_LIGHTNING_BACKEND=FakeWallet MINT_PRIVATE_KEY=tcu-offline-ecash-synthetic-mint-seed \
  MINT_LISTEN_HOST=127.0.0.1 MINT_PORT="$PORT" MINT_DATABASE="$DIR/mintdb" MINT_WATCHDOG_ENABLED=false \
  .venv/bin/mint --host 127.0.0.1 --port "$PORT"
