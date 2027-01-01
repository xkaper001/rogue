#!/bin/bash
# Checks the Blood app: types, style, tests, and that it agrees with the Go app.
set -euo pipefail
cd "$(dirname "$0")"
blood check
blood lint
blood test
./compare/compare.sh
./web.sh
./live.sh
