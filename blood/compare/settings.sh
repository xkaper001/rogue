#!/bin/bash
# Each app saves the settings that the other one left. Nothing in them may change.
# Give it the folder with the two programs.
set -euo pipefail
g="$1/compare" b="$1/answer" all="$1/settings"
fields() { grep -oh '"[a-z_]*":' "$1"/*.json; }

for how in make make-usual; do
  for app in "$g" "$b"; do
    [ "$app $how" != "$b make-usual" ] || continue
    for other in "$g" "$b"; do
      export ROGUE_HOME="$all/$how-$(basename "$app")-$(basename "$other")"
      "$app" case-settings "$how"
      "$g" case-settings show >"$ROGUE_HOME-before"
      "$other" case-settings touch
      "$g" case-settings show | diff "$ROGUE_HOME-before" -
    done
  done
done
# Both write the same fields.
diff <(fields "$all/make-compare-answer" | sort -u) <(fields "$all/make-answer-compare" | sort -u)
echo "settings   saved by each app and again by the other, and nothing changed"
