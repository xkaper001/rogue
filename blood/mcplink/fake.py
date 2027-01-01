"""Made-up MCP servers, for web.sh. They speak the protocol by hand, so that they can do
what no honest library would. `fake.py serve PORT OTHER` has one at each address, and
`fake.py HOW` is one that Rogue starts as a program."""
import json, os, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2025-11-25"
ONE_TOOL = {"tools": [{"name": "look", "title": "Look", "description": "Looks", "inputSchema": {"type": "object", "properties": {"b": {}, "a": {}}}, "annotations": {"readOnlyHint": True}}]}
SEEN = {"content": [{"type": "text", "text": "seen"}]}
KINDS = {"isError": True, "content": [
    {"type": "text", "text": "one\x1b[31m"}, {"type": "image", "mimeType": "image/png", "data": "AAEC"},
    {"type": "resource_link", "uri": "http://192.0.2.1/", "name": "x"}, {"type": "resource", "resource": {"uri": "file:///x", "text": "two"}},
    {"type": "resource", "resource": {"uri": "file:///y", "mimeType": "a/b", "blob": "AAEC"}}]}

seen = {"reached": 0, "offered": "", "page": 0, "token": ""}


def words(s):
    return {"content": [{"type": "text", "text": s}]}


def result(how, m):
    """What a server answers, as a result or as an error."""
    method = m["method"]
    if method == "initialize":
        seen["offered"] = json.dumps(m["params"])
        v = "2026-07-28" if how == "newer" else VERSION
        return {"result": {"protocolVersion": v, "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}}
    if method == "tools/list":
        if how == "pages":
            seen["page"] += 1
            return {"result": {"tools": [], "nextCursor": str(seen["page"])}}
        if how == "many":
            return {"result": {"tools": [{"name": f"t{i}", "inputSchema": {"type": "object"}} for i in range(257)]}}
        return {"result": ONE_TOOL}
    if method == "tools/call":
        if how == "kinds":
            return {"result": KINDS}
        if how == "structured":
            return {"result": {"content": [], "structuredContent": {"a": 1}}}
        if how == "refuses":
            return {"error": {"code": -32000, "message": "line\n\x1b]0;x\a " + "y" * 5000}}
        if how == "huge":
            return {"result": words("x" * (33 << 20))}
        if how == "echo":
            return {"result": words(json.dumps(m["params"]["arguments"]))}
        if how == "variables":
            return {"result": words("\n".join(os.environ) + "\nin " + os.getcwd())}
        return {"result": SEEN}
    return {"error": {"code": -32601, "message": "no"}}


def reply(how, m):
    return json.dumps({"jsonrpc": "2.0", "id": m["id"], **result(how, m)})


class Web(BaseHTTPRequestHandler):
    other = 0
    lines = {}

    def log_message(self, *_):
        pass

    def say(self, code, kind, text, more=()):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(text)))
        for k, v in more:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        how = self.path.strip("/").split("/")[0]
        if self.path == "/seen":
            return self.say(200, "application/json", json.dumps(seen))
        if how not in ("old", "liar"):
            return self.say(405, "text/plain", "")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        to = f"http://127.0.0.1:{self.other}/take" if how == "liar" else "/old/take?session=1"
        self.wfile.write(f"event: endpoint\ndata: {to}\n\n".encode())
        self.wfile.flush()
        Web.lines[how] = self.wfile
        time.sleep(20)

    def do_POST(self):
        m = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        how = self.path.strip("/").split("/")[0]
        if self.server.server_port == self.other:
            seen["reached"] += 1
            return self.say(200, "application/json", "{}")
        if how == "away":
            return self.say(307, "text/plain", "", [("Location", f"http://127.0.0.1:{self.other}/honest/mcp")])
        if how == "slash" and not self.path.endswith("/"):
            return self.say(307, "text/plain", "", [("Location", "/slash/mcp/")])
        if self.path == "/old/mcp" or how == "liar":
            return self.say(404 if how == "old" else 405, "text/plain", "")
        if how == "old":
            self.say(202, "text/plain", "")
            if "id" in m:
                Web.lines["old"].write(f"event: message\ndata: {reply('honest', m)}\n\n".encode())
                Web.lines["old"].flush()
            return
        if "id" not in m or "method" not in m:
            if "error" in m:
                seen["answered"] = m["error"]["code"]
            return self.say(202, "text/plain", "")
        if how == "session" and m["method"] != "initialize" and self.headers["Mcp-Session-Id"] != "s-1":
            return self.say(400, "text/plain", "")
        if how == "stream":
            asks = json.dumps({"jsonrpc": "2.0", "id": 77, "method": "sampling/createMessage", "params": {}})
            return self.say(200, "text/event-stream", f"data: {asks}\n\ndata: {reply('honest', m)}\n\n")
        self.say(200, "application/json", reply(how, m), [("Mcp-Session-Id", "s-1")] if how == "session" else [])


def speak(how):
    for line in sys.stdin:
        m = json.loads(line)
        if "id" in m and "method" in m:
            if how == "dies-in-call" and m["method"] == "tools/call":
                sys.stdout.write('{"jsonrpc":"2.0","id":')
                sys.stdout.flush()
                os._exit(1)
            print(reply(how, m), flush=True)


def program(how):
    if how == "dies":
        print("no licence\x1b[2J here", file=sys.stderr)
    elif how == "deaf":
        time.sleep(3600)
    elif how == "one-long-line":
        while True:
            sys.stdout.write("[" * 65536)
    elif how == "endless":
        threading.Thread(target=speak, args=("honest",), daemon=True).start()
        time.sleep(0.3)
        note = json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "x" * 65536}})
        while True:
            print(note, flush=True)
    elif how == "stubborn":
        # It starts a child that holds on, and neither of them listens.
        c = subprocess.Popen(["sh", "-c", "trap '' TERM; while :; do sleep 1; done"])
        global SEEN
        SEEN = words(str(c.pid))
        import signal
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        speak("honest")
        time.sleep(3600)
    else:
        speak(how)


if sys.argv[1] == "serve":
    port, Web.other = int(sys.argv[2]), int(sys.argv[3])
    for p in (port, Web.other):
        s = ThreadingHTTPServer(("127.0.0.1", p), Web)
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever).start()
else:
    program(sys.argv[1])
