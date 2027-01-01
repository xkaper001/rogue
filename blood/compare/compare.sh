#!/bin/bash
# Gives the Go app and the Blood app the same inputs and compares the answers.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go build -o "$work/compare" ./compare
blood build --release compare.main -o "$work/answer" >/dev/null
(cd .. && "$work/compare" make "$work/inputs")
./compare/cases.sh "$work"
"$work/answer" "$work/inputs" "$work/answers"
(cd .. && "$work/compare" check "$work/inputs" "$work/answers")
