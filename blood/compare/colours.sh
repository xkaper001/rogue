#!/bin/bash
# Runs the tests of the Blood app, and compares the colours of every screen that they draw
# with those of the Go app. What it is given goes to blood test.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work" compare/cells' EXIT
mkdir -p "$work/go/blood" "$work/theirs" compare/cells
# A copy of the Go app writes its cells wherever its tests look at a picture.
cp -r ../go.mod ../go.sum ../internal ../docs "$work/go"
mkdir "$work/go/blood/compare"
cp compare/*.go "$work/go/blood/compare"
cp compare/_inside/app/*.go "$work/go/internal/app"
cp compare/_inside/providers/*.go "$work/go/internal/providers"
cp compare/_inside/compare/*.go "$work/go/blood/compare"
cp compare/_inside/ui/*.go "$work/go/internal/ui"
sed -i.old '/^func (d \*driver) picture(/,/^}/ s/^}$/	d.cells(name)\
}/' "$work/go/internal/ui/drive_test.go"
grep -q 'd.cells(name)' "$work/go/internal/ui/drive_test.go"
(cd "$work/go" && go build -o "$work/compare" ./blood/compare)
(cd "$work/go" && ROGUE_CELLS="$work/theirs" go test -count=1 ./internal/ui >"$work/go.log" 2>&1) &
theirs=$!
blood test "$@"
wait $theirs || { cat "$work/go.log"; exit 1; }
"$work/compare" colours "$work/theirs" compare/cells
