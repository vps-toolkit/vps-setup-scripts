#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
dest="$PWD/dist"
[[ "$dest" == /* ]]
mkdir -p "$dest" build/relay
export GOCACHE="$PWD/build/relay/cache" GOWORK=off CGO_ENABLED=0 GOOS=linux
out="$PWD/build/relay"
cd relay
for arch in arm64 amd64; do
    GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/relay-$arch" .
    python3 - "$out/relay-$arch" "$dest/relay-$arch.tgz" <<'PY'
import gzip, io, pathlib, sys, tarfile
with open(sys.argv[2], 'wb') as target, gzip.GzipFile(filename='', mode='wb', fileobj=target, mtime=0) as zipped:
    with tarfile.open(fileobj=zipped, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
        for name in ['relay-linux', 'pvlab-relay.service.in', 'pvlab-xray.service', 'xray.json.in']:
            payload = pathlib.Path(sys.argv[1] if name == 'relay-linux' else name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
PY
done
