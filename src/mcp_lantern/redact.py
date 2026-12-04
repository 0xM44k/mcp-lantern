"""Hide credentials in any text that is about to be shown.

The reports describe how each server is launched. Arguments and URLs often
carry passwords and tokens, so every such string passes through here first.
Credentials are recognised by known token formats and by where they sit (URL
user info and query, secret-named flags, variables and JSON keys, headers). A
secret with none of those clues, such as a random URL path segment or the value
of a short option like -p, cannot be recognised.
"""
from __future__ import annotations

import re

HIDDEN = "[hidden]"

SECRET_PATTERNS = [
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]

# `{env:X}` and `{file:X}` are OpenCode; `$(command)` is Crush. A command that only
# echoes fixed text still stores that text, so it does not count as a reference.
REFERENCE = re.compile(
    r"^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^>]+>"
    r"|\{(?:env|file):[^{}]+\}"
    r"|\$\((?!\s*(?:echo|printf)\s+[^$()]*\))[^()]{1,300}\))\s*$")

_WORD = (r"(?:token|secret|api[_-]?key|access[_-]?key|private[_-]?key|password|passwd|passw|pwd|"
         r"credentials?)s?")
_HEADER = r"(?:proxy-authorization|authorization|x-api-key|api-key|x-auth-token|cookie)"

SECRET_FLAG = re.compile(rf"^--?(?:[\w.-]*{_WORD}|(?:[\w.-]*[_-])?pat|bearer)$", re.I)
SECRET_ASSIGN = re.compile(rf"^((?:--?)?[\w.-]*{_WORD}\s*=)(.+)$", re.I | re.S)
SECRET_ENV_NAME = re.compile(rf"{_WORD}", re.I)
# Each pattern can only start at a fixed marker, so long input is scanned once.
_USERINFO = re.compile(r"(://)([^/\s?#'\"]*)@")
_QUERY = re.compile(r"(://(?:(?!://)[^\s?#'\"])*)([?#])[^\s'\"]+")
_VALUE = r"(\"[^\"]*\"|'[^']*'|[^\s'\";]+)"
_INLINE_HEADER = re.compile(rf"\b({_HEADER}\s*:\s*(?:(?:bearer|basic|token|apikey)\s+)?)([^\s'\"]+)", re.I)
_INLINE_ASSIGN = re.compile(rf"((?<![\w.-])[\w.-]*{_WORD}\s*=\s*){_VALUE}", re.I)
_INLINE_FLAG = re.compile(rf"((?<![\w.-])--?[\w.-]*{_WORD}\s+)(?!-){_VALUE}", re.I)
_PATHLIKE = re.compile(r"^(?:~[\\/]|\.{1,2}[\\/]|[A-Za-z]:[\\/]|/[\w. -]+/)")
_SWITCH = ("true", "false", "yes", "no", "on", "off", "none", "null")
_INLINE_JSON = re.compile(rf"([\"'](?:[\w.-]*{_WORD}|{_HEADER})[\"']\s*:\s*[\"'](?:(?:bearer|basic|token|apikey)\s+)?)([^\"']+)", re.I)
_BASIC_USER = re.compile(r"((?<![\w-])(?:-u|--user|--auth)(?:\s+|=)[\"']?(?=[^\s\"':$]{0,64}[A-Za-z])[^\s\"':$]{1,64}:)([^\s\"']+)")
ENV_FLAGS = ("-e", "--env")
HEADER_FLAGS = ("-H", "--header")


def secret_label(value):
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


def is_reference(value):
    return bool(REFERENCE.match(value.strip().strip("\"'")))


def _hide_userinfo(m):
    info = m.group(2)
    password = info.split(":", 1)[1] if ":" in info else None
    if info == "git" or is_reference(info) or (password is not None and is_reference(password)):
        return m.group(0)
    return f"{m.group(1)}{HIDDEN}@"


def _harmless(name, value):
    """Values of secret-named settings that are plainly not credentials."""
    value = value.strip().strip("\"'")
    if is_reference(value) or value.lower() in _SWITCH or _PATHLIKE.match(value):
        return True
    return name.rstrip(" =\t").lower().endswith("tokens") and value.isdigit()


def _hide_group(m):
    return m.group(0) if _harmless(m.group(1), m.group(2)) else m.group(1) + HIDDEN


def scrub_text(text):
    """Redact one free-form string (a URL, a command line, an argument)."""
    text = _USERINFO.sub(_hide_userinfo, text)
    text = _QUERY.sub(lambda m: m.group(1) + m.group(2) + "…", text)
    text = _INLINE_JSON.sub(_hide_group, text)
    text = _INLINE_HEADER.sub(_hide_group, text)
    text = _INLINE_ASSIGN.sub(_hide_group, text)
    text = _INLINE_FLAG.sub(_hide_group, text)
    if re.search(r"(?<![\w-])curl(?:\.exe)?\s", text, re.I):
        text = _BASIC_USER.sub(_hide_group, text)
    for _, pattern in SECRET_PATTERNS:
        text = pattern.sub(HIDDEN, text)
    return text


def _header(value):
    """Hide the value of a "Name: value" header, keeping the name and scheme."""
    m = re.match(r"^([A-Za-z0-9-]+\s*:\s*(?:(?:bearer|basic|token|apikey)\s+)?)(.+)$", value, re.I | re.S)
    if not m:
        return scrub_text(value)
    return value if is_reference(m.group(2)) else m.group(1) + HIDDEN


def _assignment(value):
    """Hide the value of NAME=value passed as a container environment variable."""
    name, sep, val = value.partition("=")
    if not sep or not val or is_reference(val):
        return value
    return f"{name}={HIDDEN}"


def scrub_args(args, command=""):
    """Redact an argument list, using the preceding flag as context."""
    program = command.replace("\\", "/").split("/")[-1].lower()
    containers = any(p in ("docker", "docker.exe", "podman", "podman.exe") for p in [program, *map(str.lower, args[:3])])
    out, previous = [], ""
    for arg in args:
        flag, sep, rest = arg.partition("=")
        if SECRET_FLAG.match(previous) and not arg.startswith("-"):
            shown = arg if _harmless(previous, arg) else HIDDEN
        elif previous == "--auth" and re.match(r"^[^\s:/$]+:(?!//)[^\s]+$", arg):
            shown = arg.split(":", 1)[0] + ":" + HIDDEN
        elif containers and previous in ENV_FLAGS:
            shown = _assignment(arg)
        elif containers and sep and flag == "--env":
            shown = f"--env={_assignment(rest)}"
        elif previous == "--header" or (previous == "-H" and re.match(rf"^(?:[A-Za-z][A-Za-z0-9-]*:\s|{_HEADER}\s*:)", arg, re.I)):
            shown = _header(arg)
        elif sep and flag == "--header":
            shown = f"--header={_header(rest)}"
        elif (m := SECRET_ASSIGN.match(arg)) and ";" not in arg:
            shown = arg if _harmless(m.group(1), m.group(2)) else m.group(1) + HIDDEN
        else:
            shown = scrub_text(arg)
        out.append(shown)
        previous = arg
    return out


def literal_credential_args(args, command=""):
    """Indexes of arguments that hold a literal credential recognised by position.

    Known token formats are reported separately. File paths given to a
    secret-named flag are not credentials.
    """
    shown = scrub_args(args, command)
    found = []
    for i, (raw, safe) in enumerate(zip(args, shown)):
        if raw == safe or secret_label(raw):
            continue
        if _QUERY.search(raw) and _QUERY.sub(lambda m: m.group(1) + m.group(2) + "…", raw) == safe:
            if not re.search(rf"[?&#][\w.-]*(?:{_WORD}|key)=(?!\$)[^&\s]{{6,}}", raw, re.I):
                continue  # an ordinary query string
        previous = args[i - 1] if i else ""
        if previous in ENV_FLAGS or raw.startswith("--env="):
            name, _, value = raw.removeprefix("--env=").partition("=")
            if not SECRET_ENV_NAME.search(name) and not _USERINFO.search(value):
                continue
        found.append(i)
    return found
