#!/bin/bash
# Looks for calls that a Mac does not have, without a Mac. Blood writes what it would
# compile for one, and every C function that this needs must be in mac-calls.txt. Before
# a new one goes there, look at its manual page for macOS: the numbers may differ too.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
blood build --target aarch64-apple-darwin --emit ir rogue.main -o "$work/ir" >/dev/null
names() { grep -ohE "^$1 [^@]*@\"?[A-Za-z_0-9.]+" "$work"/ir/*.ll | sed 's/.*@"\{0,1\}//' | sort -u; }
names define >"$work/has"
# What begins like this comes with Blood and its packages, or is not a function of C.
names declare | grep -vE '^(llvm\.|blood_|anomaly_)' | comm -23 - "$work/has" >"$work/needs"
if comm -23 "$work/needs" <(sort mac-calls.txt) | grep .; then
  echo "a Mac may not have these calls, see mac.sh" >&2
  exit 1
fi
echo "Mac        $(wc -l <"$work/needs" | tr -d ' ') calls, and a Mac has all of them"
