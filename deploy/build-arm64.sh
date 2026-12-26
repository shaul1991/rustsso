#!/usr/bin/env bash
# Builds the linux/arm64 image on a workstation (Apple Silicon builds it natively) or in
# CI, so that nothing is compiled on the server.
#
#   deploy/build-arm64.sh [tag]             # rustsso:<tag>; default: the short commit id
#   SAVE_DIR=dist deploy/build-arm64.sh     # also dist/rustsso-<tag>-arm64.tar.gz + .sha256
#
# With SAVE_DIR the image is exported and the archive read back against its checksum. On
# the server, check it again before loading it:
#
#   scp dist/rustsso-<tag>-arm64.tar.gz* <target-host>:/tmp/
#   ssh <target-host> 'cd /tmp && sha256sum -c rustsso-<tag>-arm64.tar.gz.sha256 \
#       && gunzip -c rustsso-<tag>-arm64.tar.gz | docker load'
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
revision=$(git -C "$ROOT" rev-parse HEAD)
[[ -z $(git -C "$ROOT" status --porcelain) ]] || revision+=-dirty
tag=${1:-${revision:0:12}}
image=rustsso:$tag

docker build --platform linux/arm64 --build-arg "REVISION=$revision" -t "$image" "$ROOT"

built=$(docker image inspect "$image" --format \
    '{{.Os}}/{{.Architecture}} user={{.Config.User}} revision={{index .Config.Labels "org.opencontainers.image.revision"}}')
[[ $built == "linux/arm64 user=10001:10001 revision=$revision" ]] || {
    echo "build-arm64: $image is not what was asked for: $built" >&2
    exit 1
}
echo "$image $built"

if [[ -n ${SAVE_DIR:-} ]]; then
    mkdir -p "$SAVE_DIR"
    archive=rustsso-$tag-arm64.tar.gz
    docker save "$image" | gzip >"$SAVE_DIR/$archive"
    cd "$SAVE_DIR"
    if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
    "${sum[@]}" "$archive" >"$archive.sha256"
    gzip -t "$archive"
    "${sum[@]}" -c "$archive.sha256"
fi
