#!/bin/sh
# Pair two Python clients through a relay on localhost:8799 and exchange messages both ways.
# Usage: clients/python/interop.sh WORKDIR   (WORKDIR must not be in a synced folder)
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${1:?workdir}
mkdir -p "$WORK"
docker build -q -t pqlnk-py "$REPO/clients/python" >/dev/null
py() { docker run --rm --network host -v "$REPO":/src -v "$WORK":/work pqlnk-py python -m pqlnk.cli "$@"; }
link() { python3 -c 'import json,sys;print(json.load(sys.stdin)["link"])'; }

py --home /work/a init --relay http://localhost:8799 --name alice
py --home /work/b init --relay http://localhost:8799 --name bob
LINK=$(py --home /work/a invite --note hi --name bob | link)
py --home /work/b accept "$LINK" --name alice --wait 0
py --home /work/a sync
py --home /work/b sync
py --home /work/a send bob "hello bob"
py --home /work/b inbox
py --home /work/b send alice "hello alice"
py --home /work/a wait --timeout 10
