#!/bin/bash
# Tests what talks to websites against made-up services on this computer.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
server=
others=
trap '[ -z "$server" ] || kill "$server"; [ -z "$others" ] || kill "$others"; rm -rf "$work"' EXIT
echo "subjectAltName=DNS:localhost" >"$work/name"
make() { # a name, and when it is good
  openssl req -new -newkey rsa:2048 -nodes -keyout "$work/$1.key" -subj "/CN=$1" -out "$work/$1.csr" 2>/dev/null
  openssl x509 -req -in "$work/$1.csr" -signkey "$work/$1.key" "${@:2}" -extfile "$work/name" -out "$work/$1.pem" 2>/dev/null
}
make right -days 2
make other -days 2
# OpenSSL 4 takes no day before today, and the ones before 3.4 no exact time.
make old -days -1 || make old -not_before 20250101000000Z -not_after 20250102000000Z
python3 -I - "$work" 2>/dev/null <<'P' &
import ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

work, reached, keys = sys.argv[1], [], []

class Service(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, text, code=200):
        self.send_response(code)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        if self.path == "/headers":
            if isinstance(self.connection, ssl.SSLSocket) and "Authorization" in self.headers:
                keys.append(1)
            self.answer("".join(f"{k.lower()}: {v}\n" for k, v in self.headers.items()))
        elif self.path.startswith("/limits"):
            self.send_response(200 if self.path == "/limits" else 400)
            self.send_header("x-ratelimit-limit-requests", "14400")
            self.send_header("X-RateLimit-Limit-Tokens", "18,000")
            self.send_header("x-ratelimit-reset-requests", "2m59.56s")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/keys":
            self.answer(str(len(keys)))
        elif self.path == "/no":
            self.answer("made-up-key", 401)
        elif self.path == "/elsewhere":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:18091/there")
            self.end_headers()
        elif self.path == "/there":
            reached.append(1)
            self.answer("there")
        elif self.path == "/reached":
            self.answer("yes" if reached else "no")
        elif self.path == "/silent":
            time.sleep(1)
        else:
            self.answer("", 404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"] or 0)).decode()
        if self.path == "/echo":
            return self.answer(body)
        self.send_response(200)
        self.end_headers()
        for word in ["one", "two", "three"]:
            self.wfile.write(word.encode() + b"\n")
            self.wfile.flush()
            time.sleep(0.2)

def serve(port, cert=None):
    s = ThreadingHTTPServer(("127.0.0.1", port), Service)
    if cert:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(f"{work}/{cert}.pem", f"{work}/{cert}.key")
        s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever).start()

serve(18092, "right")
serve(18093, "old")
serve(18091)
P
server=$!
cp mcplink/fake.py "$work"
python3 -I mcplink/fake.py serve 18095 18096 2>/dev/null &
others=$!
for _ in $(seq 50); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:18091/up && break; sleep 0.1; done
for _ in $(seq 50); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:18095/seen && break; sleep 0.1; done
ROGUE_WEB_TEST=$work blood test web_live mcplink_live

# The program itself, with the layers of main.blood. Nobody has the address 192.0.2.1, so
# an AI service there does not answer in time. Only an MCP server may not be there at all.
blood build rogue.main -o "$work/rogue" >/dev/null
said=$(printf '{"url":"http://192.0.2.1:9/models","begin":1500,"all":1500}' | "$work/rogue" helper web | tr -d '\0')
case "$said" in
  *"no computer with that name"* | "") echo "an AI service on the internet cannot be reached: $said" >&2; exit 1 ;;
esac
said=$(python3 -I -c 'import struct, sys
o = b"{\"server\":{\"address\":\"http://192.0.2.1:9/mcp\"}}"
sys.stdout.buffer.write(b"o" + struct.pack(">I", len(o)) + o)' | "$work/rogue" helper server | tr -d '\0')
case "$said" in
  *"leads outside your own network"*) ;;
  *) echo "an MCP server outside is not refused: $said" >&2; exit 1 ;;
esac
echo "Program    its helpers reach what they may, and nothing else"
