#!/usr/bin/env bash
# The Go checks every push must pass. Run this before pushing; CI runs it too.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -f go.mod ]; then
  echo "No Go code yet, so there is nothing to check."
  exit 0
fi

unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "These files need gofmt:"
  echo "$unformatted"
  exit 1
fi

go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
