#!/bin/sh
# Builds the runners for Linux tools hosts, and puts them beside Rogue. Say where
# Rogue is, or it uses bin/.
set -eu
cd "$(dirname "$0")/.."
to=${1:-bin}
mkdir -p "$to"
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$to/rogue-linux-$arch" ./cmd/rogue
done
echo "built $to/rogue-linux-amd64 and $to/rogue-linux-arm64"
