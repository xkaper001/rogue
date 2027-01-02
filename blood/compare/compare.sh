#!/bin/bash
# Gives the Go app and the Blood app the same inputs and compares the answers.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# A copy of the Go app gets the files in _inside, which reach what only the app itself can.
mkdir -p "$work/go/blood"
cp -r ../go.mod ../go.sum ../internal "$work/go"
cp -r compare "$work/go/blood"
cp compare/_inside/app/*.go "$work/go/internal/app"
cp compare/_inside/providers/*.go "$work/go/internal/providers"
cp compare/_inside/compare/*.go "$work/go/blood/compare"
(cd "$work/go" && go build -o "$work/compare" ./blood/compare)
blood build --release compare.main -o "$work/answer" >/dev/null
(cd .. && "$work/compare" make "$work/inputs")
./compare/cases.sh "$work"
./compare/settings.sh "$work"
"$work/answer" "$work/inputs" "$work/answers"
(cd .. && "$work/compare" check "$work/inputs" "$work/answers")
