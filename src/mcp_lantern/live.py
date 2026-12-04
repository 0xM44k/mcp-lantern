"""Read a server's real tool list, only when the user asks for it by name.

This is the one part of mcp-lantern that runs or contacts anything. A local
(stdio) server is started with the command written in the config; a remote one
is sent HTTP requests. Only discovery requests and `tools/list` are sent: no tool
is ever called.

Both protocol styles in use are spoken: the stateless one introduced in the
2026-07-28 revision (`server/discover`, metadata on every request) and the
earlier one that opens with `initialize`.
"""
from __future__ import annotations

import ipaddress
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

MODERN = "2026-07-28"
LEGACY = "2025-11-25"
MAX_MESSAGE = 4_000_000          # bytes in one JSON-RPC message
MAX_STREAM = 16_000_000          # bytes read from one server in total
MAX_PAGES = 100
MAX_TOOLS = 2000
PROBE_WAIT = 10.0                # silence after the discovery probe before trying the older opening
MODERN_ERRORS = (-32020, -32021, -32022)
UNSUPPORTED_VERSION = -32022
CLIENT = {"name": "mcp-lantern", "version": __version__}
# The variables a local server gets from your environment besides those in its config.
BASE_ENV = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "TMPDIR",
            "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE",
            "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "USERNAME", "HOMEDRIVE", "HOMEPATH", "WINDIR")
_REFERENCE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}|\{env:([A-Za-z_][A-Za-z0-9_]*)\}")
_WHOLE = re.compile(r"^(?:\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%)$")
_UNSUPPORTED = re.compile(r"\$\{|\$\(|\{file:|\{env:")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_CMD_SPECIAL = re.compile(r"[&|<>^%!()\"\r\n]")


class LiveError(Exception):
    """The tool list could not be read. The message is safe to show."""


class _Gone(LiveError):
    """The local server's process ended."""


class _GoneAtProbe(LiveError):
    """It ended on the first request, as some older servers do before `initialize`."""


def expand(value: str, allowed):
    """Fill in variable references the user allowed with --pass-env.

    Returns (text, None), or (None, reason) when something cannot be filled in.
    Nothing is ever executed or read from a file.
    """
    refused = []

    def put(name):
        if name not in allowed:
            refused.append(f"{name} (allow it with --pass-env {name})")
        elif name not in os.environ:
            refused.append(f"{name} (not set in your environment)")
        else:
            return os.environ[name]
        return ""

    whole = _WHOLE.match(value)
    if whole:
        text = put(whole.group(1) or whole.group(2))
    else:
        if _UNSUPPORTED.search(_REFERENCE.sub("", value)):
            return None, "uses a reference form that mcp-lantern does not fill in"
        text = _REFERENCE.sub(lambda m: put(m.group(1) or m.group(2)), value)
    if refused:
        return None, "needs " + ", ".join(refused)
    return text, None


def child_environment(server, allowed):
    env = {k: os.environ[k] for k in (*BASE_ENV, *allowed) if k in os.environ}
    skipped = []
    for name, value in server.env.items():
        text, reason = expand(value, allowed)
        if reason:
            skipped.append(f"{name}: {reason}")
        elif "\0" in name or "\0" in text or "=" in name or not name:
            skipped.append(f"{name}: not a usable variable")
        else:
            env[name] = text
    return env, skipped


def remote_headers(server, allowed):
    headers, skipped = {}, []
    for name, value in server.headers.items():
        text, reason = expand(value, allowed)
        if reason:
            skipped.append(f"{name}: {reason}")
        elif not _HEADER_NAME.match(name) or any(c in text for c in "\r\n\0"):
            skipped.append(f"{name}: not a valid HTTP header")
        elif name.lower() not in ("host", "content-length", "transfer-encoding", "connection"):
            headers[name] = text
    return headers, skipped


def _literal(value, what, allowed):
    text, reason = expand(value, allowed)
    if reason:
        raise LiveError(f"the {what} {reason}")
    if "\0" in text:
        raise LiveError(f"the {what} holds a null byte")
    return text


def _next_cursor(result, seen):
    cursor = result.get("nextCursor")
    if cursor is None or cursor == "":
        return None
    if not isinstance(cursor, str) or cursor in seen:
        raise LiveError("the server repeated or garbled a page cursor")
    seen.add(cursor)
    return cursor


def _collect(request):
    """Follow tools/list pages. `request(cursor)` returns one result object."""
    tools, cursor, seen = [], None, set()
    for _ in range(MAX_PAGES):
        result = request(cursor)
        if result.get("resultType", "complete") != "complete":
            raise LiveError("the server asked for more input before listing its tools")
        page = result.get("tools")
        if not isinstance(page, list):
            raise LiveError("the tools/list reply has no tool list")
        tools += [t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str)]
        if len(tools) > MAX_TOOLS:
            raise LiveError(f"the server lists more than {MAX_TOOLS} tools")
        cursor = _next_cursor(result, seen)
        if cursor is None:
            return tools
    raise LiveError(f"the server sent more than {MAX_PAGES} pages of tools")


def _meta():
    return {"io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientInfo": CLIENT,
            "io.modelcontextprotocol/clientCapabilities": {}}


def _initialize_params():
    return {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": CLIENT}


def _result_of(reply, method):
    if "error" in reply:
        error = reply["error"] if isinstance(reply["error"], dict) else {}
        raise LiveError(f"{method} failed: error {error.get('code')} {str(error.get('message', ''))[:200]}")
    if not isinstance(reply.get("result"), dict):
        raise LiveError(f"the {method} reply has no result object")
    return reply["result"]


def _supported(reply):
    data = reply.get("error", {}).get("data") if isinstance(reply.get("error"), dict) else None
    listed = data.get("supported") if isinstance(data, dict) else None
    return [v for v in listed if isinstance(v, str)] if isinstance(listed, list) else []


def _error_code(reply):
    error = reply.get("error") if isinstance(reply, dict) else None
    return error.get("code") if isinstance(error, dict) else None


# ---------------------------------------------------------------- local servers

class _Pipe:
    """Newline-delimited JSON-RPC with a child process."""

    def __init__(self, argv, env, cwd, deadline):
        options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" \
            else {"start_new_session": True}
        try:
            self.proc = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
        except (OSError, ValueError) as e:
            raise LiveError(f"could not start the command: {getattr(e, 'strerror', None) or e}") from e
        self.deadline = deadline
        self.lines = queue.Queue(maxsize=1000)
        self.errors = bytearray()
        self.stopped = threading.Event()
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self._read_out, self._read_err)]
        for t in self.threads:
            t.start()

    def _offer(self, item):
        while not self.stopped.is_set():
            try:
                return self.lines.put(item, timeout=0.1)
            except queue.Full:
                continue

    def _read_out(self):
        total = 0
        try:
            while not self.stopped.is_set():
                line = self.proc.stdout.readline(MAX_MESSAGE + 1)
                if not line:
                    break
                total += len(line)
                if len(line) > MAX_MESSAGE or total > MAX_STREAM:
                    self._offer(LiveError("the server sent more data than mcp-lantern accepts"))
                    return
                self._offer(line)
        except (OSError, ValueError):
            pass
        self._offer(None)

    def _read_err(self):
        try:
            while True:
                chunk = self.proc.stderr.read1(4096)
                if not chunk:
                    return
                self.errors = (self.errors + chunk)[-2000:]
        except (OSError, ValueError):
            pass

    def send(self, message):
        try:
            self.proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
            self.proc.stdin.flush()
        except (OSError, ValueError) as e:
            raise _Gone(self._ended()) from e

    def _ended(self):
        self.threads[1].join(0.5)
        last = bytes(self.errors).decode("utf-8", "replace").strip().splitlines()
        code = self.proc.poll()
        text = "the server stopped before answering" + (f" (exit code {code})" if code is not None else "")
        return text + (f"; last error line: {last[-1][:300]}" if last else "")

    def receive(self, ids, wait=None):
        """The next reply to one of `ids`, or None after `wait` seconds of silence."""
        limit = self.deadline if wait is None else min(self.deadline, time.monotonic() + wait)
        while True:
            left = limit - time.monotonic()
            try:
                if left <= 0:
                    raise queue.Empty
                line = self.lines.get(timeout=left)
            except queue.Empty:
                if wait is not None and time.monotonic() < self.deadline:
                    return None
                raise LiveError("timed out waiting for the server") from None
            if isinstance(line, LiveError):
                raise line
            if line is None:
                self._offer(None)
                raise _Gone(self._ended())
            try:
                message = json.loads(line.decode("utf-8"))
            except (ValueError, RecursionError):
                continue                                 # stray log output on stdout
            if not isinstance(message, dict):
                continue
            if "method" in message:
                if "id" in message:                      # an older server asking us something
                    answer = {"result": {}} if message["method"] == "ping" \
                        else {"error": {"code": -32601, "message": "not supported"}}
                    self.send({"jsonrpc": "2.0", "id": message["id"], **answer})
                continue
            if message.get("id") in ids:
                return message

    def close(self):
        """Close the input, then stop the whole process group if it lingers."""
        try:
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        self.stopped.set()
        if os.name == "nt":
            if self.proc.poll() is None:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            # A launcher such as npx can exit and leave its child running in the group.
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.proc.pid, sig)
                except (ProcessLookupError, PermissionError):
                    break
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    continue
                time.sleep(0.1)
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for t in self.threads:
            t.join(1)
        for stream in (self.proc.stdout, self.proc.stderr):
            if not any(t.is_alive() for t in self.threads):
                stream.close()


def resolve_program(program, path):
    """The file that `program` names, searching only absolute folders on `path`.

    The current folder is never searched, so a file planted in a project cannot
    stand in for the intended program.
    """
    windows = os.name == "nt"
    if os.path.dirname(program):
        if not os.path.isabs(program):
            raise LiveError(f"the command {program!r} is a relative path; write it in full")
        candidates = [program]
    else:
        folders = (path or os.defpath).split(os.pathsep)
        candidates = [os.path.join(d, program) for d in folders if os.path.isabs(d)]
    if windows:
        endings = [e for e in (os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";") if e]
        if os.path.splitext(program)[1].upper() not in [e.upper() for e in endings]:
            candidates = [c + e for c in candidates for e in endings]
    for candidate in candidates:
        if os.path.isfile(candidate) and (windows or os.access(candidate, os.X_OK)):
            return candidate
    raise LiveError(f"the command {program!r} was not found")


def command_line(server, allowed):
    """The argument list that would be run for a local server."""
    program = _literal(server.command, "command", allowed)
    args = [_literal(a, f"argument {i + 1}", allowed) for i, a in enumerate(server.args)]
    env, _ = child_environment(server, allowed)
    found = resolve_program(program, env.get("PATH"))
    if os.name == "nt" and found.lower().endswith((".cmd", ".bat")):
        # cmd.exe re-reads the arguments of a batch file, so what runs could differ from what was shown.
        if any(_CMD_SPECIAL.search(a) for a in args):
            raise LiveError("an argument to this batch file holds characters that cmd.exe would reinterpret")
    return [found, *args]


def _list_local(server, allowed, timeout):
    argv = command_line(server, allowed)
    env, _ = child_environment(server, allowed)
    deadline = time.monotonic() + timeout
    with _Scratch() as cwd:
        for probe in (True, False):
            pipe = _Pipe(argv, env, cwd, deadline)
            try:
                return _talk(pipe, probe)
            except _GoneAtProbe:
                pass                                       # start it again and open the older way
            finally:
                pipe.close()


class _Scratch:
    """An empty working directory for the server, removed afterwards if possible."""

    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix="lantern-")
        return self.path

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


def _talk(pipe, probe):
    if probe:
        try:
            pipe.send({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": _meta()}})
            reply = pipe.receive({1}, wait=PROBE_WAIT)
        except _Gone as e:
            raise _GoneAtProbe(str(e)) from e
        if reply is not None and "result" in reply:
            return _modern_local(pipe, reply)
        if reply is not None and _error_code(reply) in MODERN_ERRORS:
            if not (_error_code(reply) == UNSUPPORTED_VERSION and LEGACY in _supported(reply)):
                _result_of(reply, "server/discover")
    pipe.send({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": _initialize_params()})
    answer = pipe.receive({1, 2})
    while answer.get("id") == 1:
        if "result" in answer:                           # a slow newer server answered the probe after all
            return _modern_local(pipe, answer)
        answer = pipe.receive({1, 2})
    opened = _result_of(answer, "initialize")
    pipe.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    capabilities = opened.get("capabilities")
    tools = []
    if isinstance(capabilities, dict) and "tools" in capabilities:
        ids = iter(range(3, 3 + MAX_PAGES))

        def request(cursor):
            number = next(ids)
            params = {"cursor": cursor} if cursor else {}
            pipe.send({"jsonrpc": "2.0", "id": number, "method": "tools/list", "params": params})
            return _result_of(pipe.receive({number}), "tools/list")
        tools = _collect(request)
    return {"protocol": str(opened.get("protocolVersion", "unknown")), "tools": tools}


def _modern_local(pipe, discovered):
    result = _result_of(discovered, "server/discover")
    capabilities = result.get("capabilities")
    tools = []
    if not isinstance(capabilities, dict) or "tools" in capabilities:
        ids = iter(range(101, 101 + MAX_PAGES))

        def request(cursor):
            number = next(ids)
            params = {"_meta": _meta(), **({"cursor": cursor} if cursor else {})}
            pipe.send({"jsonrpc": "2.0", "id": number, "method": "tools/list", "params": params})
            return _result_of(pipe.receive({number}), "tools/list")
        tools = _collect(request)
    return {"protocol": MODERN, "tools": tools}


# --------------------------------------------------------------- remote servers

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # headers must not follow to another host
        return None


def _is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url):
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        parts.port
    except ValueError as e:
        raise LiveError("the URL is not valid") from e
    if parts.scheme not in ("https", "http") or not host:
        raise LiveError("only http and https servers can be contacted")
    if parts.scheme == "http" and not _is_loopback(host):
        raise LiveError("refusing to contact a remote server over unencrypted HTTP")
    if parts.username is not None or parts.password is not None:
        raise LiveError("the URL holds a user name or password; move it to a header")
    return host


class _Http:
    def __init__(self, url, headers, deadline):
        self.url, self.headers, self.deadline = url, headers, deadline
        handlers = [_NoRedirect()]
        if _is_loopback(check_url(url)):
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)
        self.total = 0

    def _left(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise LiveError("timed out waiting for the server")
        return left

    def post(self, message, extra, method="POST"):
        """(status, headers, reply). `reply` is the JSON-RPC response, or None."""
        headers = {**self.headers, "Accept": "application/json, text/event-stream",
                   "User-Agent": f"mcp-lantern/{__version__}", **extra}
        data = None
        if message is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(message).encode("utf-8")
        request = urllib.request.Request(self.url, data=data, headers=headers, method=method)
        try:
            try:
                response = self.opener.open(request, timeout=self._left())
            except urllib.error.HTTPError as e:
                response = e
            with response:
                status = response.getcode()
                if 300 <= status < 400:
                    raise LiveError(f"the server redirected (HTTP {status}); redirects are not followed")
                if status in (401, 403):
                    raise LiveError(f"the server requires authorization (HTTP {status})")
                if message is None or "id" not in message:
                    return status, response.headers, None
                kind = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                read = self._events if kind == "text/event-stream" else self._body
                return status, response.headers, read(response, message["id"])
        except LiveError:
            raise
        except (urllib.error.URLError, OSError, ValueError) as e:
            reason = getattr(e, "reason", e)
            raise LiveError(f"could not reach the server: {str(reason)[:200]}") from e
        except Exception as e:                           # http.client raises its own family
            raise LiveError(f"the server's answer could not be read ({type(e).__name__})") from e

    def _count(self, chunk):
        self.total += len(chunk)
        if self.total > MAX_STREAM:
            raise LiveError("the server sent more data than mcp-lantern accepts")
        self._left()

    def _body(self, response, wanted):
        data = bytearray()
        while True:
            chunk = response.read1(65536)
            if not chunk:
                break
            self._count(chunk)
            data += chunk
            if len(data) > MAX_MESSAGE:
                raise LiveError("the server sent more data than mcp-lantern accepts")
        return _reply_in(bytes(data), wanted)

    def _events(self, response, wanted):
        data = []
        size = 0
        while True:
            line = response.readline(MAX_MESSAGE + 1)
            self._count(line)
            text = line.rstrip(b"\r\n")
            if text.startswith(b"data:"):
                value = text[5:]
                data.append(value[1:] if value.startswith(b" ") else value)
                size += len(value)
                if size > MAX_MESSAGE:
                    raise LiveError("the server sent more data than mcp-lantern accepts")
            elif not text and data:
                reply = _reply_in(b"\n".join(data), wanted)
                if reply is not None:
                    return reply
                data, size = [], 0
            if not line:
                return _reply_in(b"\n".join(data), wanted) if data else None


def _reply_in(raw, wanted):
    try:
        message = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(message, dict) or "method" in message:
        return None
    if "error" in message and message.get("id") is None:  # errors about the request as a whole
        return message
    return message if message.get("id") == wanted else None


def _need(status, reply, method):
    if reply is None:
        raise LiveError(f"{method} got no usable answer (HTTP {status})")
    return _result_of(reply, method)


def _list_remote(server, allowed, timeout):
    url = _literal(server.url, "URL", allowed)
    headers, _ = remote_headers(server, allowed)
    http = _Http(url, headers, time.monotonic() + timeout)

    def modern(method, number, params):
        message = {"jsonrpc": "2.0", "id": number, "method": method, "params": {"_meta": _meta(), **params}}
        return http.post(message, {"MCP-Protocol-Version": MODERN, "Mcp-Method": method})

    status, _, reply = modern("server/discover", 1, {})
    if reply is not None and "result" in reply and status == 200:
        capabilities = _result_of(reply, "server/discover").get("capabilities")
        tools = []
        if not isinstance(capabilities, dict) or "tools" in capabilities:
            ids = iter(range(101, 101 + MAX_PAGES))

            def request(cursor):
                s, _, r = modern("tools/list", next(ids), {"cursor": cursor} if cursor else {})
                return _need(s, r, "tools/list")
            tools = _collect(request)
        return {"protocol": MODERN, "tools": tools}
    code = _error_code(reply)
    if code in MODERN_ERRORS and not (code == UNSUPPORTED_VERSION and LEGACY in _supported(reply)):
        _result_of(reply, "server/discover")
    if status >= 500:
        raise LiveError(f"the server failed (HTTP {status})")

    status, response_headers, reply = http.post(
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": _initialize_params()}, {})
    if status in (404, 405) and reply is None:
        raise LiveError(f"the server did not accept initialize (HTTP {status}); "
                        "the old HTTP+SSE transport is not supported")
    opened = _need(status, reply, "initialize")
    version = str(opened.get("protocolVersion", LEGACY))
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", version):
        raise LiveError("the server named an invalid protocol version")
    session = response_headers.get("Mcp-Session-Id")
    extra = {"MCP-Protocol-Version": version}
    if session:
        extra["Mcp-Session-Id"] = session
    try:
        status, _, _ = http.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, extra)
        if status >= 300:
            raise LiveError(f"the server refused the initialized notice (HTTP {status})")
        capabilities = opened.get("capabilities")
        tools = []
        if isinstance(capabilities, dict) and "tools" in capabilities:
            ids = iter(range(3, 3 + MAX_PAGES))

            def request(cursor):
                number = next(ids)
                params = {"cursor": cursor} if cursor else {}
                s, _, r = http.post({"jsonrpc": "2.0", "id": number, "method": "tools/list",
                                     "params": params}, extra)
                return _need(s, r, "tools/list")
            tools = _collect(request)
    finally:
        if session:
            try:
                http.post(None, extra, method="DELETE")
            except LiveError:
                pass
    return {"protocol": version, "tools": tools}


def list_tools(server, allowed=(), timeout=60.0):
    """{"protocol": str, "tools": [tool, ...]} for one configured server."""
    if server.kind == "remote":
        return _list_remote(server, tuple(allowed), timeout)
    return _list_local(server, tuple(allowed), timeout)
