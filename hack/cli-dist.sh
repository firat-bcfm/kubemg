#!/bin/sh
# Builds the kubemg CLI for every platform it is published for, as the archives
# a release carries, the Claude Desktop extension made of three of them, and a
# SHA256SUMS over them all. Beside the extension is the server.json that lists it
# in the MCP registry.
#
#   hack/cli-dist.sh VERSION [OUT]     (OUT is relative to cli/, default dist)
#
# One script for `make cli-dist` and the release workflow, so what a developer
# builds and what a tag publishes are the same files. Pure Go with CGO off: a
# cross-build is the same binary a native one would be.
set -eu

VERSION=${1:?usage: hack/cli-dist.sh VERSION [OUT]}
OUT=${2:-dist}
PLATFORMS=${CLI_PLATFORMS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"}

cd "$(dirname "$0")/../cli"
rm -rf "$OUT"
mkdir -p "$OUT/binaries"

for target in $PLATFORMS; do
  os=${target%/*}
  arch=${target#*/}
  ext=""
  [ "$os" = windows ] && ext=".exe"
  name="kubemg_${VERSION}_${os}_${arch}"
  mkdir -p "$OUT/$name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" \
    -o "$OUT/$name/kubemg$ext" ./cmd/kubemg
  cp LICENSE "$OUT/$name/"
  mkdir -p "$OUT/binaries/$os-$arch"
  cp "$OUT/$name/kubemg$ext" "$OUT/binaries/$os-$arch/"
  if [ "$os" = windows ]; then
    (cd "$OUT" && zip -qr "$name.zip" "$name")
  else
    tar -C "$OUT" -czf "$OUT/$name.tar.gz" "$name"
  fi
  rm -rf "${OUT:?}/$name"
done

# The extension needs these three; a build for one platform goes without it.
if [ -f "$OUT/binaries/darwin-amd64/kubemg" ] && [ -f "$OUT/binaries/darwin-arm64/kubemg" ] &&
  [ -f "$OUT/binaries/windows-amd64/kubemg.exe" ]; then
  go run ./tools/mcpb -version "$VERSION" -in "$OUT/binaries" -out "$OUT/kubemg_${VERSION}.mcpb" \
    -registry "$OUT/kubemg_${VERSION}_server.json"
fi
rm -rf "${OUT:?}/binaries"

(cd "$OUT" && sha256sum kubemg_* > SHA256SUMS)
echo "built $(ls "$OUT" | grep -c '^kubemg_') files in cli/$OUT"
