"""A small stand-in MCP server for the live-mode tests.

Written from the published protocol description. The first argument picks a
behaviour; the second, if given, is a file that receives every request.

    python stand_in_server.py modern
    python stand_in_server.py legacy-http <log>   (prints its port)
"""
import json
import os
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODERN = "2026-07-28"
TOOLS = [
    {"name": "read_file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "fetch_url", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}},
    {"name": "run_command", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}}},
]
MODE = sys.argv[1]
LOG = sys.argv[2] if len(sys.argv) > 2 else None


def log(entry):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


def page(params):
    """Two pages, so that cursors are exercised."""
    if MODE.startswith("loop"):
        return {"tools": TOOLS[:1], "nextCursor": "again"}
    if params.get("cursor") == "p2":
        return {"tools": TOOLS[1:]}
    return {"tools": TOOLS[:1], "nextCursor": "p2"}


def answer(message, state):
    """The JSON-RPC reply to one request, as a dict, or None for a notification."""
    method, number = message.get("method"), message.get("id")
    params = message.get("params") or {}
    if number is None:
        if method == "notifications/initialized":
            state["ready"] = True
        return None

    def ok(result):
        return {"jsonrpc": "2.0", "id": number, "result": result}

    def error(code, text, data=None):
        extra = {} if data is None else {"data": data}
        return {"jsonrpc": "2.0", "id": number, "error": {"code": code, "message": text, **extra}}

    if MODE.startswith(("modern", "loop")):
        meta = params.get("_meta") or {}
        if meta.get("io.modelcontextprotocol/protocolVersion") != MODERN \
                or "io.modelcontextprotocol/clientCapabilities" not in meta:
            return error(-32602, "missing request metadata")
        if method == "server/discover":
            return ok({"resultType": "complete", "supportedVersions": [MODERN], "capabilities": {"tools": {}}})
        if method == "tools/list":
            return ok({"resultType": "complete", "ttlMs": 0, "cacheScope": "private", **page(params)})
        return error(-32601, "Method not found")
    if MODE.startswith("future"):
        return error(-32022, "Unsupported protocol version", {"supported": ["2099-01-01"]})
    if method == "initialize":
        state["opened"] = True
        return ok({"protocolVersion": "2025-11-25", "capabilities": {} if MODE.startswith("notools") else {"tools": {}},
                   "serverInfo": {"name": "stand-in", "version": "1"}})
    if method == "tools/list" and state.get("ready"):
        return ok(page(params))
    return error(-32601, "Method not found")


def serve_stdio():
    state = {}
    if MODE == "crash":
        print("stand-in: cannot start, token " + os.environ.get("STAND_IN_TOKEN", ""), file=sys.stderr)
        return 3
    if MODE == "silent":
        time.sleep(60)
        return 0
    if MODE == "child":                                   # leaves a grandchild behind, like a launcher
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        log({"child": child.pid})
    for line in sys.stdin:
        message = json.loads(line)
        log(message)
        if MODE == "fragile" and not state.get("opened") and message.get("method") != "initialize":
            return 1                                      # an old server that exits on an early request
        if MODE == "deaf" and message.get("method") == "server/discover":
            continue                                      # an old server that ignores what it does not know
        if MODE == "modern-dies" and message.get("method") == "tools/list":
            return 1
        if MODE == "noisy":
            print("starting up, this is not JSON", flush=True)
        if MODE == "asks" and message.get("method") == "tools/list":
            print(json.dumps({"jsonrpc": "2.0", "id": "s1", "method": "roots/list"}), flush=True)
            log(json.loads(sys.stdin.readline()))
        if MODE == "huge":
            print("x" * 5_000_000, flush=True)
        if MODE == "env" and message.get("method") == "initialize":
            log({"env": dict(os.environ), "cwd": os.getcwd()})
        reply = answer(message, state)
        if reply is not None:
            print(json.dumps(reply), flush=True)
    return 0


class Handler(BaseHTTPRequestHandler):
    state = {}

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", kind="application/json", extra=()):
        self.send_response(status)
        if body:
            self.send_header("Content-Type", kind)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        log({"http": "DELETE", "headers": dict(self.headers)})
        self._send(200)

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        log({"http": "POST", "headers": dict(self.headers), "body": message})
        method = message.get("method")
        if MODE == "redirect-http":
            return self._send(307, extra=[("Location", "/elsewhere")])
        if MODE == "auth-http":
            return self._send(401)
        if MODE.startswith("modern"):
            if self.headers.get("MCP-Protocol-Version") != MODERN or self.headers.get("Mcp-Method") != method:
                bad = {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32020, "message": "headers"}}
                return self._send(400, json.dumps(bad).encode())
        elif MODE.startswith(("legacy", "notools")):
            if method != "initialize" and self.headers.get("Mcp-Session-Id") != "session-1":
                return self._send(400, b"Bad Request: no session", "text/plain")
        reply = answer(message, self.state)
        if reply is None:
            return self._send(202)
        body = json.dumps(reply).encode()
        extra = [("Mcp-Session-Id", "session-1")] if method == "initialize" else []
        if "sse" in MODE:
            note = b'data: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'
            body = b": keep-alive\n\n" + note + b"event: message\ndata: " + body + b"\n\n"
            return self._send(200, body, "text/event-stream", extra)
        self._send(200, body, extra=extra)


if __name__ == "__main__":
    if MODE.endswith("http"):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        print(server.server_address[1], flush=True)
        server.serve_forever()
    sys.exit(serve_stdio())
