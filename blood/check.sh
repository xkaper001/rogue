#!/bin/bash
# Checks the Blood app: types, style, tests, and that it agrees with the Go app.
set -euo pipefail
cd "$(dirname "$0")"
blood check
blood lint
./mac.sh
./compare/colours.sh # runs every test, and compares how the screens look
./compare/compare.sh
./web.sh
./live.sh
