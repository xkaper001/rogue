#!/bin/bash
# Builds the runner for an ARM Linux tools host on a Mac, and puts it beside Rogue,
# which it builds too.
# README.md says what has to be in the folder that this uses.
set -euo pipefail
cd "$(dirname "$0")"
kit=${ROGUE_LINUX_KIT:-../../linux-build}
cc=$(cd "$kit" && pwd)/sysroot/usr/bin/clang
[ -x "$cc" ] || { echo "there is no $cc, see README.md" >&2; exit 1; }
new=rogue-linux-arm64.new
trap 'rm -f "$new"' EXIT
BLOOD_CC="$cc" blood build --release --target linux-arm64 rogue.main -o "$new" >/dev/null
file "$new" | grep -q 'ELF 64-bit.*ARM aarch64' || { echo "this is no program for ARM Linux" >&2; exit 1; }
mv "$new" rogue-linux-arm64
# Both have to speak the same language, so they are always built together.
blood build --release rogue.main -o rogue >/dev/null
echo "Runner     rogue-linux-arm64, $(wc -c <rogue-linux-arm64 | tr -d ' ') bytes"
