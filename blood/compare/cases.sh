#!/bin/bash
# Opens the same made-up workspaces with the Go app and with the Blood app, and
# compares what they read. Give it the folder with the two programs.
set -euo pipefail
cd "$(dirname "$0")/../.."
export ROGUE_HOME="$1/home" ROGUE_WORKSPACES="$1/workspaces"
g="$1/compare" b="$1/answer" w="$1/cases"
mkdir -p "$w"
rounds=0

# Both apps read the same from it, and SQLite finds no damage.
same() {
  "$g" case-check "$1" >"$w/check"
  grep -qx ok "$w/check" || { echo "$1 is damaged after $2"; head "$w/check"; exit 1; }
  "$b" case-show "$1" >"$w/blood"
  "$g" case-show "$1" >"$w/go"
  "$b" case-show "$1" >"$w/again"
  diff "$w/go" "$w/blood" >"$w/diff" || { echo "$1 reads differently after $2 (< go, > blood)"; head -40 "$w/diff"; exit 1; }
  cmp -s "$w/blood" "$w/again" || { echo "$1 changed when the Go app opened it after $2"; exit 1; }
  rounds=$((rounds + 1))
}

"$b" case-steps . >"$w/blood"
"$g" case-steps internal/casefile/migrations >"$w/go"
cmp "$w/go" "$w/blood" # the same migrations

# Each app adds to what the other one left, and sometimes stops in the middle.
turn() { # NAME ROUND APP HOW
  local app="$g"
  [ "$3" = go ] || app="$b"
  "$app" "case-$4" "$w/$1" "$2"
  same "$w/$1" "round $2 by $3 ($4)"
}
turn a 0 go make; turn a 1 blood make; turn a 2 go crash; turn a 3 blood crash; turn a 4 go make; turn a 5 blood make
turn b 0 blood make; turn b 1 go make; turn b 2 blood crash; turn b 3 go crash; turn b 4 blood make; turn b 5 go make

# The tables are the same whoever made them.
"$g" case-check "$w/a" >"$w/go"
"$g" case-check "$w/b" >"$w/blood"
diff "$w/go" "$w/blood"

# A workspace from every older version.
for n in $(seq 1 12); do
  "$g" case-old "$w/go-$n" "$n"
  cp -r "$w/go-$n" "$w/blood-$n"
  "$g" case-make "$w/go-$n" 1
  "$b" case-make "$w/blood-$n" 1
  same "$w/go-$n" "an update by go from version $n"
  same "$w/blood-$n" "an update by blood from version $n"
  "$g" case-check "$w/go-$n" >"$w/go"
  "$g" case-check "$w/blood-$n" >"$w/blood"
  diff "$w/go" "$w/blood"
done
echo "workspaces $rounds times read the same by both apps"
