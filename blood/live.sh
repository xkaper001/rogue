#!/bin/bash
# Starts real tools through sudo, against a web server in this script. It runs only
# on throwaway machines: ROGUE_LIVE_TESTS=1 CI=true ./live.sh
set -euo pipefail
cd "$(dirname "$0")"
if [ "${ROGUE_LIVE_TESTS:-}" != 1 ] || [ "${CI:-}" != true ]; then
  echo "live tests: skipped, because they start real programs as other users"
  exit 0
fi
work=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server"; rm -rf "$work"' EXIT
rogue=${ROGUE_BINARY:-$work/rogue}
[ -n "${ROGUE_BINARY:-}" ] || blood build rogue.main -o "$rogue"
chmod 755 "$work" # the users of the tools are others

if [ "$(id -u)" = 0 ]; then
  ROGUE_BINARY=$rogue blood test runner_live
else
  echo "runner_live: skipped, because it needs root"
fi
# It leaves the runner in /opt/rogue-blood.
ROGUE_BINARY=$rogue blood test hosts_live

export ROGUE_HOME=$work/home ROGUE_WORKSPACES=$work/workspaces
me=$(hostname -I | awk '{print $1}')
python3 -I - "$me" >"$work/asked" 2>/dev/null <<'P' &
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        print(self.path, flush=True)
        self.send_response(200)
        self.end_headers()
        if self.path != "/slow":
            self.wfile.write(b"<title>Practice target</title>")
            return
        try:
            while True:
                self.wfile.write(b"started\n")
                self.wfile.flush()
                time.sleep(0.2)
        except OSError:
            pass

ThreadingHTTPServer((sys.argv[1], 18081), Target).serve_forever()
P
server=$!
asked() { for _ in $(seq 100); do grep -qx "$1" "$work/asked" && return; sleep 0.1; done; fail "nobody asked for $1"; }
fail() { echo "live tests: $1"; cat "$work/out" "$work/err" 2>/dev/null; exit 1; }
runs() { timeout 60 "$rogue" "$@" >"$work/out" 2>"$work/err" || fail "rogue $* failed"; }
refused() { ! timeout 60 "$rogue" "$@" >"$work/out" 2>"$work/err" || fail "rogue $* went through"; }
says() { grep -q -- "$1" "$work/out" "$work/err" || fail "nothing says: $1"; }

for _ in $(seq 50); do curl -s -o /dev/null "http://$me:18081/up" && break; sleep 0.1; done
runs new practice --permission own_lab --target "$me" --never 10.0.0.10 --without-gateway
runs run practice page_check "http://$me:18081/" --json
says '"title": "Practice target"'
says '"enforced": false'
asked /
refused run practice page_check http://10.0.0.10/
says 'is excluded'

# Ctrl-C while a tool waits for an answer.
"$rogue" run practice command "curl -sN http://$me:18081/slow" >"$work/out" 2>"$work/err" &
tool=$!
asked /slow
kill -INT "$tool"
! wait "$tool" || fail "a stopped action ended well"
says cancelled
runs open practice
says 'cancelled: curl'
runs inventory
says curl
if command -v nmap >/dev/null; then
  runs run practice service_scan "$me" --set ports=10
  says 'Saved as E-003'
fi
left=$(ps -eo uid=,pid=,stat=,args= | awk '$1 >= 1879048192 && $1 <= 2147483000 && $3 !~ /^Z/')
[ -z "$left" ] || fail "a tool is still running: $left"
echo "live tests: passed"
