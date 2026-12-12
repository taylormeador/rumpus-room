#!/usr/bin/env bash
# Sync this repo to the test VM and build it there.
#
#   scripts/vm.sh                 sync + build
#   scripts/vm.sh <command...>    sync + build, then run <command> on the VM
#                                 from the repo directory, e.g.
#                                 scripts/vm.sh sudo ./target/debug/rumpus create example-config.json --name t1
#
# Override the target with RUMPUS_VM (user@host) and RUMPUS_VM_DIR.
set -euo pipefail

VM="${RUMPUS_VM:-taylor@10.0.10.200}"
DIR="${RUMPUS_VM_DIR:-rumpus-room}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> syncing $REPO -> $VM:$DIR"
rsync -az --delete --exclude target/ --exclude .git/ "$REPO/" "$VM:$DIR/"

echo "==> building on $VM"
# cargo installed via rustup isn't on PATH in non-interactive ssh sessions
ssh "$VM" "source \"\$HOME/.cargo/env\" 2>/dev/null; cd '$DIR' && cargo build"

if [ $# -gt 0 ]; then
    echo "==> running: $*"
    # -t so interactive containers (a shell) get a terminal
    ssh -t "$VM" "cd '$DIR' && $(printf '%q ' "$@")"
fi
