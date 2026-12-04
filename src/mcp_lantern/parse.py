"""Read MCP client configs (JSON, JSONC or Codex TOML) into a uniform server list.

Nothing here connects to a server or runs a command. Files are only read.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from .redact import is_reference, secret_label

try:
    import tomllib                              # Python 3.11 and newer
except ImportError:                             # pragma: no cover
    tomllib = None

MAX_BYTES = 2_000_000
# `context_servers` is Zed; `mcp` is OpenCode and Crush.
SERVER_KEYS = ("mcpServers", "servers", "context_servers", "mcp")
URL_KEYS = ("url", "serverUrl", "httpUrl")      # httpUrl is Gemini CLI
MAX_DEPTH = 4
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# The per-server key each client reads to run tools without asking first.
APPROVE_KEYS = {"cline": "autoApprove", "kiro": "autoApprove", "roo": "alwaysAllow"}


class ConfigError(Exception):
    pass


class NoServers(ConfigError):
    """The file was read and parsed, and it defines no MCP server."""


@dataclass
class Server:
    name: str
    source: str            # file the server came from
    pointer: str           # JSON pointer-ish location inside that file
    kind: str              # "stdio" or "remote"
    command: str = ""
    args: list = field(default_factory=list)
    env: dict = field(default_factory=dict)
    url: str = ""
    headers: dict = field(default_factory=dict)
    raw_keys: list = field(default_factory=list)
    uid: str = ""
    disabled: str = ""     # "" (on), "honoured" (this client skips it) or "unconfirmed"
    approvals: list = field(default_factory=list)       # Approval records, one per setting found
    header_pointers: dict = field(default_factory=dict) # header name -> where it was written
    auth_configured: bool = False                       # credentials come from outside the headers
    literal_secrets: dict = field(default_factory=dict) # setting name -> where a secret value is written
    env_key: str = "env"                                # the setting `env` was read from
    command_list: bool = False                          # program and arguments share one `command` list

    def args_at(self, index: int | None = None) -> str:
        """Where the arguments, or one of them, are written in the file."""
        key = "command" if self.command_list else "args"
        if index is None:
            return f"{self.pointer}/{key}"
        return f"{self.pointer}/{key}/{index + 1 if self.command_list else index}"

    @property
    def ident(self) -> str:
        return self.uid or f"{os.path.basename(self.source)}:{self.name}"

    @property
    def haystack(self) -> str:
        """Lower-cased text that catalog patterns are matched against."""
        parts = [self.command, *[str(a) for a in self.args], self.url]
        return " ".join(parts).lower().replace("\\", "/")


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, respecting strings."""
    out, i, n = [], 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            stop = n if end == -1 else end + 2
            out.append("\n" * text.count("\n", i, stop) or " ")
            i = stop
        else:
            out.append(c)
            i += 1
    cleaned = "".join(out)
    # trailing commas before } or ]
    res, in_str, i = [], False, 0
    while i < len(cleaned):
        c = cleaned[i]
        if in_str:
            res.append(c)
            if c == "\\" and i + 1 < len(cleaned):
                res.append(cleaned[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            res.append(c)
        elif c == ",":
            j = i + 1
            while j < len(cleaned) and cleaned[j] in " \t\r\n":
                j += 1
            if j < len(cleaned) and cleaned[j] in "}]":
                i += 1
                continue
            res.append(c)
        else:
            res.append(c)
        i += 1
    return "".join(res)


def _looks_like_server(v: Any) -> bool:
    return isinstance(v, dict) and any(k in v for k in ("command", *URL_KEYS))


@dataclass
class Approval:
    where: str             # JSON pointer of the setting
    key: str               # the setting as written, e.g. "trust"
    tools: list            # named tools; empty when every tool is covered
    every: bool
    known: bool            # the client this file belongs to documents the setting


def _client_of(path: str) -> str:
    """Which client reads this file, judged only by its documented name or place."""
    full = os.path.abspath(path).replace("\\", "/").lower()
    name = full.rsplit("/", 1)[-1]
    if name == "cline_mcp_settings.json":
        return "cline"
    if name == "mcp_settings.json" or full.endswith("/.roo/mcp.json"):
        return "roo"
    if full.endswith("/.kiro/settings/mcp.json"):
        return "kiro"
    if full.endswith("/.gemini/settings.json"):
        return "gemini"
    if name == "config.toml":
        return "codex"
    if name in ("opencode.json", "opencode.jsonc"):
        return "opencode"
    if name in ("crush.json", ".crush.json"):
        return "crush"
    return ""


def _disabled_state(spec: dict, client: str) -> str:
    """Whether the entry is switched off, and whether its client acts on that.

    Cline, Roo Code, Kiro, Crush and OpenCode document `"disabled": true`;
    Codex documents `enabled = false`, and so did OpenCode's first layout.
    Other clients may ignore the flag, so elsewhere the server is still counted.
    """
    if client in ("codex", "opencode") and spec.get("enabled") is False:
        return "honoured"
    if spec.get("disabled") is not True:
        return ""
    return "honoured" if client in ("cline", "roo", "kiro", "crush", "opencode") else "unconfirmed"


def _named(value: Any):
    """(every tool?, names) for an approval list such as ["a", "b"] or "*"."""
    if value == "*":
        return True, []
    names = [str(x) for x in value if isinstance(x, str) and x] if isinstance(value, list) else []
    return ("*" in names), ([] if "*" in names else names)


def _approvals(spec: dict, client: str, pointer: str) -> list:
    """Settings that let a server's tools run without a confirmation prompt."""
    out = []
    if client == "codex":
        if spec.get("default_tools_approval_mode") == "approve":
            out.append(Approval(f"{pointer}/default_tools_approval_mode",
                                'default_tools_approval_mode = "approve"', [], True, True))
        tools = spec.get("tools")
        names = sorted(str(n) for n, t in tools.items()
                       if isinstance(t, dict) and t.get("approval_mode") == "approve") if isinstance(tools, dict) else []
        if names:
            out.append(Approval(f"{pointer}/tools", 'approval_mode = "approve"', names, False, True))
        return out
    if spec.get("trust") is True:
        out.append(Approval(f"{pointer}/trust", '"trust": true', [], True, client == "gemini"))
    for key in ("autoApprove", "alwaysAllow"):
        value = spec.get(key)
        every, names = _named(value)
        if value is True:                        # not a documented form in any client checked
            out.append(Approval(f"{pointer}/{key}", f'"{key}": true', [], True, False))
        elif every or names:
            out.append(Approval(f"{pointer}/{key}", f'"{key}"', names, every, APPROVE_KEYS.get(client) == key))
    return out


def _find_blocks(node: Any, pointer: str, depth: int):
    if depth > MAX_DEPTH or not isinstance(node, dict):
        return
    for key, val in node.items():
        if key in SERVER_KEYS and isinstance(val, dict) and any(_looks_like_server(s) for s in val.values()):
            yield f"{pointer}/{key}", val
        elif isinstance(val, dict):
            yield from _find_blocks(val, f"{pointer}/{key}", depth + 1)


def _as_str_list(v: Any) -> list:
    return [str(x) for x in v] if isinstance(v, list) else []


def _as_str_map(v: Any) -> dict:
    return {str(k): str(x) for k, x in v.items()} if isinstance(v, dict) else {}


def _launch_fields(spec: dict) -> dict:
    """Program, arguments and variables, from whichever shape the client uses.

    Most clients write `command` and `args`. OpenCode writes one list in
    `command` and names the variables `environment`. Older Zed settings nest
    `path`, `args` and `env` inside `command`.
    """
    command, args = spec.get("command"), _as_str_list(spec.get("args"))
    env_key = "environment" if "environment" in spec and "env" not in spec else "env"
    env, as_list = spec.get(env_key), False
    if isinstance(command, list):
        parts = [str(x) for x in command]
        command, args, as_list = (parts[0] if parts else ""), parts[1:] + args, True
    elif isinstance(command, dict) and "path" in command:
        args = _as_str_list(command.get("args")) or args
        if isinstance(command.get("env"), dict):
            env, env_key = command["env"], "command/env"
        command = command.get("path")
    return {"command": str(command or ""), "args": args, "env": _as_str_map(env),
            "env_key": env_key, "command_list": as_list}


def _read_text(path: str) -> str:
    try:
        size = os.path.getsize(path)
    except OSError as e:
        raise ConfigError(f"{path}: {e.strerror}") from e
    if size > MAX_BYTES:
        raise ConfigError(f"{path}: file is larger than {MAX_BYTES} bytes; refusing to parse")
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            return fh.read()
    except OSError as e:
        raise ConfigError(f"{path}: {e.strerror}") from e
    except UnicodeDecodeError as e:
        raise ConfigError(f"{path}: not a UTF-8 text file") from e


def _json_blocks(path: str, text: str):
    try:
        data = json.loads(strip_jsonc(text))
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: not valid JSON ({e.msg} at line {e.lineno})") from e
    except RecursionError as e:
        raise ConfigError(f"{path}: JSON is nested too deeply") from e
    except ValueError as e:                      # e.g. an integer too long to convert
        raise ConfigError(f"{path}: not valid JSON") from e
    return list(_find_blocks(data, "", 0))


def _toml_blocks(path: str, text: str):
    """Codex keeps servers in `[mcp_servers.<name>]` tables."""
    if tomllib is None:
        raise ConfigError(f"{path}: reading TOML needs Python 3.11 or newer; this file was not checked")
    try:
        data = tomllib.loads(text)
    except RecursionError as e:
        raise ConfigError(f"{path}: TOML is nested too deeply") from e
    except ValueError as e:                      # TOMLDecodeError is a ValueError
        at = re.search(r"\(at (line \d+, column \d+|end of document)\)", str(e))
        raise ConfigError(f"{path}: not valid TOML" + (f" ({at.group(1)})" if at else "")) from e
    block = data.get("mcp_servers")
    return [("/mcp_servers", block)] if isinstance(block, dict) else []


def _only_reference(value: str) -> bool:
    """True when a header value holds no literal beyond an authentication scheme."""
    return is_reference(re.sub(r"^\s*(?:bearer|basic|token|apikey)\s+", "", value, flags=re.I))


def _codex_env(spec: dict, env: dict) -> dict:
    """Add the host variables Codex forwards through `env_vars`, written as references.

    An entry is a name or a table with `name` and `source`. A variable also set in `env` keeps that value."""
    out = dict(env)
    entries = spec.get("env_vars")
    for entry in entries if isinstance(entries, list) else []:
        name = entry.get("name") if isinstance(entry, dict) else entry
        if isinstance(name, str) and name and name not in out:
            out[name] = "${" + name + "}" if ENV_NAME.match(name) else name
    return out


def _codex_secrets(spec: dict, pointer: str) -> dict:
    """Secrets written into the `oauth` sub-table, which Codex documents with a client_secret."""
    oauth = spec.get("oauth")
    value = oauth.get("client_secret") if isinstance(oauth, dict) else None
    if isinstance(value, str) and value.strip() and not is_reference(value):
        return {"oauth.client_secret": f"{pointer}/oauth/client_secret"}
    return {}


def _codex_headers(spec: dict, pointer: str):
    """Headers Codex will send, with variable names written as references.

    A value that is a recognised token, or not a variable name at all, is kept
    as written so that the credential check sees it. When two settings name the
    same header, a literal value is never replaced by another one.
    """
    headers, where = {}, {}

    def put(name, value, at):
        if name in headers and not _only_reference(headers[name]):
            if _only_reference(value):
                return
            name = f"{name} (also {at.rsplit('/', 2)[-2]})"
        headers[name], where[name] = value, at

    def reference(var):
        return "${" + var + "}" if ENV_NAME.match(var) and not secret_label(var) else var

    for name, value in _as_str_map(spec.get("http_headers")).items():
        put(name, value, f"{pointer}/http_headers/{name}")
    for name, var in _as_str_map(spec.get("env_http_headers")).items():
        put(name, reference(var), f"{pointer}/env_http_headers/{name}")
    var = spec.get("bearer_token_env_var")
    if isinstance(var, str) and var:
        name = "Authorization"
        at = f"{pointer}/bearer_token_env_var"
        if name in headers and not _only_reference(headers[name]):
            if not _only_reference(reference(var)):
                headers[f"{name} (also bearer_token_env_var)"] = "Bearer " + reference(var)
                where[f"{name} (also bearer_token_env_var)"] = at
        else:
            headers[name], where[name] = "Bearer " + reference(var), at
    return headers, where


def load_file(path: str) -> list:
    text = _read_text(path)
    toml = path.lower().endswith(".toml")
    client = _client_of(path)
    servers = []
    for pointer, block in (_toml_blocks if toml else _json_blocks)(path, text):
        for name, spec in block.items():
            if not _looks_like_server(spec):
                continue
            where = f"{pointer}/{name}"
            url = str(next((spec[k] for k in URL_KEYS if spec.get(k)), ""))
            launch = _launch_fields(spec)
            kind = "remote" if url and not launch["command"] else "stdio"
            literal_secrets = {}
            if toml:
                headers, header_pointers = _codex_headers(spec, where)
                launch["env"] = _codex_env(spec, launch["env"])
                literal_secrets = _codex_secrets(spec, where)
            else:
                headers, header_pointers = _as_str_map(spec.get("headers")), {}
            servers.append(Server(
                name=str(name), source=path, pointer=where, kind=kind,
                url=url, **launch,
                headers=headers, raw_keys=sorted(spec.keys()),
                disabled=_disabled_state(spec, client),
                approvals=_approvals(spec, client, where),
                header_pointers=header_pointers,
                auth_configured=toml and bool(spec.get("http_headers_helper") or isinstance(spec.get("oauth"), dict)
                                              or isinstance(spec.get("auth"), str)),
                literal_secrets=literal_secrets,
            ))
    if not servers:
        looked = ("[mcp_servers.<name>] tables" if toml else ", ".join(SERVER_KEYS))
        raise NoServers(f"{path}: no MCP server definitions found "
                        f"(looked for {looked} with command, {' or '.join(URL_KEYS)})")
    return servers
