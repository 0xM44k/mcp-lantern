"""Config-level checks. Each returns findings; none reads anything but the config.

Findings never quote a credential: values are described or hidden (see redact.py).
"""
from __future__ import annotations

import re

from .redact import REFERENCE, literal_credential_args, scrub_args, scrub_text, secret_label

SECRET_NAME = re.compile(r"(token|secret|api[_-]?key|passw(or)?d|passwd|credential|private[_-]?key)", re.I)
AUTH_HEADERS = ("authorization", "x-api-key", "api-key", "x-auth-token")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]", "::1")
POSIX_SHELLS = {"sh", "bash", "zsh", "dash", "fish"}
POWERSHELLS = {"powershell", "pwsh"}
CONTAINER_ENGINES = {"docker", "podman", "nerdctl"}
UNENCRYPTED = {"http://": "HTTP", "ws://": "WebSocket"}
RUNNERS = {"npx", "bunx", "uvx", "pipx", "pnpx"}
RUNNER_SUBCMDS = {("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x"), ("npm", "exec"), ("pipx", "run"), ("uv", "tool")}
BROAD_ROOTS = {"/", "~", "$home", "${home}", "%userprofile%", "/users", "/home", "/root", "/etc", "/var",
               "c:/", "c:", "d:/", "d:", "c:/users", "c:/windows"}
HOME_DIR = re.compile(r"^(?:[a-z]:)?/(?:users|home)/[^/]+$")
# Options of each launcher family whose next argument is a value, not the package.
VALUE_OPTIONS = {
    "npm": {"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig", "--prefix", "--workspace", "-w", "--node-options"},
    "uv": {"--from", "--with", "--with-requirements", "--with-editable", "--python", "-p", "--index", "--index-url",
           "--extra-index-url", "--default-index", "--env-file", "--directory", "--cache-dir", "--constraint", "-c", "--find-links"},
    "pipx": {"--spec", "--python", "--pip-args", "--index-url"},
}
# Options whose value is the package that gets installed.
PACKAGE_OPTIONS = {"npm": {"-p", "--package"}, "uv": {"--from"}, "pipx": {"--spec"}}
DOCKER_VALUE_OPTIONS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "-p", "--publish", "--network", "--net", "-w",
    "--workdir", "-u", "--user", "--entrypoint", "--platform", "-m", "--memory", "--cpus", "--add-host", "-h",
    "--hostname", "-l", "--label", "--label-file", "--security-opt", "--cap-add", "--cap-drop", "--device", "--pull",
    "--restart", "--tmpfs", "--ulimit", "--shm-size", "--gpus", "--runtime", "--pid", "--ipc", "--dns", "--expose",
    "--log-driver", "--log-opt", "--group-add", "--sysctl", "--stop-signal", "--cidfile", "--userns", "--cgroupns",
}


def redact(label):
    return f"{label} (value hidden)"


def _finding(rule, severity, confidence, server, title, detail, fix, where):
    return {"rule": rule, "severity": severity, "confidence": confidence, "server": server.ident,
            "title": scrub_text(title), "detail": detail, "fix": fix, "location": f"{server.source} {where}"}


def _program(command):
    return command.replace("\\", "/").split("/")[-1].lower().removesuffix(".cmd").removesuffix(".exe")


def _auth_header(name):
    """True for headers that carry a credential: the standard ones and secret-named ones."""
    name = name.lower().split(" (also ")[0]
    return name in AUTH_HEADERS or bool(SECRET_NAME.search(name))


def _secret_like(name, value, credential):
    """Long enough to be a credential rather than a switch or a scheme name."""
    if name.lower().split(" (also ")[0] in AUTH_HEADERS:
        return len(value) > 12
    return len(credential) >= 8 and not credential.isdigit()


def check_secrets(s):
    out = []
    env_name = s.env_key.replace("/", ".")
    for key, val in s.env.items():
        label = secret_label(val)
        if label:
            out.append(_finding("LNT-C001", "high", "high", s, f"{label} written in {env_name}.{key}",
                                redact(label) + " is stored in a config file that is often synced, committed or shared.",
                                "Rotate this credential now, then pass it by reference from your secret store or OS environment.",
                                f"{s.pointer}/{s.env_key}/{key}"))
        elif SECRET_NAME.search(key) and len(val.strip()) >= 8 and not REFERENCE.match(val):
            out.append(_finding("LNT-C001", "medium", "medium", s, f"{env_name}.{key} looks like a literal secret",
                                "The variable name suggests a credential and the value is not a variable reference (value hidden).",
                                "Use an environment reference instead of the literal value, and rotate it if the file was ever shared.",
                                f"{s.pointer}/{s.env_key}/{key}"))
    for key, where in s.literal_secrets.items():
        out.append(_finding("LNT-C001", "medium", "medium", s, f"{key} written in the config file",
                            "A client secret is stored as a literal value (value hidden) in a file that is often synced, committed or shared.",
                            "Remove it from the file and let the client store it, or keep it in your secret store, and rotate it if the file was ever shared.",
                            where))
    for key, val in s.headers.items():
        label = secret_label(val)
        auth_like = _auth_header(key)
        credential = re.sub(r"^\s*(?:bearer|basic|token|apikey)\s+", "", val, flags=re.I).strip()
        if (label or (auth_like and _secret_like(key, val, credential))) and not REFERENCE.match(credential):
            out.append(_finding("LNT-C001", "high" if label else "medium", "high" if label else "medium", s,
                                f"Credential written in header {key}", redact(label or "Header value") + " is stored in the config file.",
                                "Use OAuth if the server supports it, or reference the token from the environment.",
                                s.header_pointers.get(key, f"{s.pointer}/headers/{key}")))
    for where, arg in [*[(s.args_at(), a) for a in s.args], (f"{s.pointer}/url", s.url)]:
        label = secret_label(arg)
        if label:
            out.append(_finding("LNT-C001", "high", "high", s, f"{label} written in arguments or URL",
                                redact(label) + " appears on a command line or URL; command lines are visible to other local users and logs.",
                                "Move it to an environment reference and rotate it.", where))
    for i in literal_credential_args(s.args, s.command):
        out.append(_finding("LNT-C001", "medium", "medium", s, "Credential written in arguments",
                            f"Argument {i + 1} holds a literal password or token (value hidden). Command lines are visible to other local users and logs.",
                            "Move it to an environment reference and rotate it if the file was ever shared.", s.args_at(i)))
    userinfo = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]*)@", s.url, re.I)
    if userinfo and not secret_label(s.url) and scrub_text(s.url) != s.url:
        out.append(_finding("LNT-C001", "medium", "medium", s, "Credential written in the server URL",
                            "The URL carries user information, which is stored in the config and often logged (value hidden).",
                            "Send credentials in a header or use OAuth.", f"{s.pointer}/url"))
    if re.search(r"[?&#](token|key|api[_-]?key|access_token)=(?!\$)[^&\s]{6,}", s.url, re.I):
        out.append(_finding("LNT-C001", "high", "medium", s, "Credential in URL query string",
                            "Query strings are logged by proxies and servers (value hidden).",
                            "Send credentials in a header or use OAuth.", f"{s.pointer}/url"))
    return out


def _launcher(command, args):
    """The program and arguments that actually run, looking through `cmd /c`."""
    if _program(command) == "cmd" and len(args) > 1 and args[0].lower() == "/c":
        return args[1], args[2:], 2
    return command, args, 0


def _package_arg(s):
    """(runner, package, index into s.args) for launchers that download code."""
    command, args, offset = _launcher(s.command, s.args)
    cmd = _program(command)
    low = [a.lower() for a in args]
    if cmd == "uv" and low[:2] == ["tool", "run"]:
        runner, skip = "uv tool run", 2
    elif cmd in RUNNERS:
        runner, skip = cmd, 0
        if cmd == "pipx" and low[:1] == ["run"]:
            runner, skip = "pipx run", 1
    elif args and (cmd, low[0]) in RUNNER_SUBCMDS and cmd != "uv":
        runner, skip = f"{cmd} {low[0]}", 1
    else:
        return None
    family = "uv" if cmd in ("uvx", "uv") else "pipx" if cmd == "pipx" else "npm"
    i = skip
    while i < len(args):
        a = args[i]
        flag, sep, value = a.partition("=")
        if sep and flag in PACKAGE_OPTIONS[family]:
            return runner, value, offset + i
        if a in PACKAGE_OPTIONS[family] and i + 1 < len(args):
            return runner, args[i + 1], offset + i + 1
        if a in VALUE_OPTIONS[family]:
            i += 2
            continue
        if not a.startswith("-"):
            return runner, a, offset + i
        i += 1
    return None


def _is_pinned(package, runner):
    """True when the spec names one exact artefact; None for a local path."""
    if package.startswith((".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", package) or package.startswith("file:"):
        return None
    if len(package) > 400:
        return False
    if "://" in package or package.startswith(("git+", "github:")) or "#" in package:
        rest = re.sub(r"^[^:]+://(?:[^/]*@)?", "", package)
        return bool(re.search(r"[@#](?:[0-9a-fA-F]{40}|v?\d+(?:\.\d+)+[^/@#]*)(?:#.*)?$", rest)
                    or "#sha256=" in rest)
    if "==" in package:
        version = package.split("==", 1)[1]
        return bool(version) and "*" not in version and "," not in version
    name = package[1:] if package.startswith("@") else package
    if "@" not in name:
        return False
    version = name.rsplit("@", 1)[1]
    parts = r"\d+(?:\.\d+)+" if runner.startswith(("uv", "pipx")) else r"\d+\.\d+\.\d+"
    return bool(re.fullmatch(rf"v?{parts}(?:[-+.]?[0-9A-Za-z][0-9A-Za-z.+-]*)?", version))


def check_pinning(s):
    out = []
    shown = scrub_args(s.args, s.command)
    got = _package_arg(s)
    if got:
        runner, package, index = got
        if _is_pinned(package, runner) is False:
            label = shown[index].partition("=")[2] if shown[index].startswith("--") else shown[index]
            out.append(_finding("LNT-C002", "medium", "high", s, f"{label} is not pinned to a version",
                                f"`{runner}` fetches and runs whatever is current each launch, so a compromised release would run on your machine with your server's access.",
                                "Pin an exact version (for example name@1.2.3) and review changes before upgrading.", s.args_at()))
    if _program(s.command) in CONTAINER_ENGINES:
        out += _check_container(s, shown)
    return out


def _image_index(args):
    """Index of the image in `run` or `container run`; None for other commands."""
    if "run" not in args:
        return None
    i = args.index("run")
    if "compose" in args[:i]:
        return None                       # the next word is a service, not an image
    i += 1
    while i < len(args):
        if args[i] in DOCKER_VALUE_OPTIONS:
            i += 2
        elif args[i].startswith("-"):
            i += 1
        else:
            return i
    return None


def _option_values(args, *names):
    for i, a in enumerate(args):
        flag, sep, value = a.partition("=")
        if flag in names:
            if sep:
                yield value
            elif i + 1 < len(args):
                yield args[i + 1]


def _check_container(s, shown):
    out = []
    where = s.args_at()
    i = _image_index(s.args)
    if i is not None:
        image = s.args[i]
        if "@sha256:" not in image and (":" not in image.split("/")[-1] or image.endswith(":latest")):
            out.append(_finding("LNT-C002", "medium", "medium", s, f"Container image {shown[i]} has no fixed tag or digest",
                                "An untagged or :latest image can change under you.", "Pin a version tag or, better, a digest.", where))
    flat = " ".join(s.args)
    # Options after the image belong to the program inside the container.
    options = s.args if i is None else s.args[:i]
    if any(a.lower() in ("--privileged", "--privileged=true") for a in options):
        out.append(_finding("LNT-C006", "high", "high", s, "Container runs with --privileged", "A privileged container has near-host access.", "Remove --privileged and grant only the specific capabilities needed.", where))
    for cap in _option_values(options, "--cap-add"):
        name = cap.upper().removeprefix("CAP_")
        if name in ("ALL", "SYS_ADMIN", "SYS_MODULE"):
            out.append(_finding("LNT-C006", "high", "high", s, f"Container is granted the {name} capability", "This capability allows escape from the container or control of the host kernel.", "Remove it and grant only a narrow capability the server needs.", where))
    if "host" in _option_values(options, "--pid"):
        out.append(_finding("LNT-C006", "medium", "high", s, "Container shares the host process namespace", "The server can see, and with enough privilege control, host processes.", "Remove --pid=host.", where))
    if "docker.sock" in flat or "podman.sock" in flat:
        out.append(_finding("LNT-C006", "high", "high", s, "Container engine socket is mounted", "Access to the engine socket gives control of other containers and usually of the host.", "Do not mount the socket into an MCP server container.", where))
    if (re.search(r"(-v|--volume)(\s+|=)/:", flat)
            or re.search(r"--mount(\s+|=)(?:\S*,)?(?:source|src)=/(?:,|\s|$)", flat)):
        out.append(_finding("LNT-C006", "high", "high", s, "Host root directory is mounted into the container", "The whole host filesystem is visible to the server.", "Mount only the single directory the server needs, read-only if possible.", where))
    if "host" in _option_values(options, "--network", "--net"):
        out.append(_finding("LNT-C006", "medium", "medium", s, "Container uses the host network", "The container can reach services bound to localhost.", "Use a user-defined network and publish only needed ports.", where))
    return out


def _runs_a_string(program, args):
    """True when a shell is told to interpret text: -c, -lc, /c, -EncodedCommand."""
    for a in (x.lower() for x in args):
        if program in POSIX_SHELLS and (re.fullmatch(r"-[a-z]*c[a-z]*", a) or a == "--command"):
            return True
        if program == "cmd" and a in ("/c", "/k"):
            return True
        if program in POWERSHELLS and len(a) > 1 and a[0] in "-/" and (
                "command".startswith(a[1:]) or "encodedcommand".startswith(a[1:]) or a[1:] == "ec"):
            return True
    return False


def check_command_shape(s):
    out = []
    if _runs_a_string(_program(s.command), s.args):
        # `cmd /c npx ...` is the usual way to start npx on Windows, not a script.
        _, inner, offset = _launcher(s.command, s.args)
        plain_wrapper = bool(offset) and _package_arg(s) is not None and not re.search(r"[&|<>^;]", " ".join(inner))
        if not plain_wrapper:
            out.append(_finding("LNT-C003", "medium", "high", s, "Server is launched through a shell string",
                                "A shell wrapper hides what really runs and makes quoting mistakes exploitable.",
                                "Call the program directly with its arguments in `args`.", f"{s.pointer}/command"))
    flat = " ".join([s.command, *s.args]).lower()
    if re.search(r"(curl|wget)[^|]{0,2000}\|\s*(sudo\s+)?(sh|bash|zsh)", flat):
        out.append(_finding("LNT-C003", "high", "high", s, "Downloads and runs a script in one step",
                            "Piping a download into a shell executes unreviewed remote code every launch.",
                            "Install a reviewed, pinned release instead.", s.args_at()))
    return out


def _host(url):
    host = re.sub(r"^[a-z+]+://", "", url.lower()).split("/")[0].split("?")[0].split("@")[-1]
    return host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"


def _unencrypted(s, url, where):
    for scheme, label in UNENCRYPTED.items():
        if url.lower().startswith(scheme) and _host(url) not in LOCAL_HOSTS:
            return [_finding("LNT-C004", "high", "high", s, f"Remote server uses unencrypted {label}",
                             "Tool calls and any credentials cross the network in clear text.",
                             "Use https:// or wss://, or keep the server on localhost.", where)]
    return []


def check_disabled(s):
    if s.disabled != "unconfirmed":
        return []
    return [_finding("LNT-C009", "info", "high", s, "Marked disabled but still counted",
                     "This file's client is not one known to honour \"disabled\", so the server is included in flows.",
                     "Remove the entry if you do not want it started.", f"{s.pointer}/disabled")]


def check_approvals(s, caps):
    """Tools that run without the person being asked first."""
    out = []
    for a in s.approvals:
        names = ", ".join(scrub_text(t) for t in a.tools[:8]) + (f" and {len(a.tools) - 8} more" if len(a.tools) > 8 else "")
        what = "Every tool" if a.every else f"{len(a.tools)} named tool{'s' if len(a.tools) > 1 else ''}"
        title = f"{what} can run without a confirmation prompt" + ("" if a.every else f": {names}")
        which = "any tool on this server" if a.every else "this tool" if len(a.tools) == 1 else "these tools"
        detail = f"`{a.key}` is set, so the model can call {which} without asking you. Injected text then needs no human approval to act."
        if not a.known:
            out.append(_finding("LNT-C010", "info", "low", s, f"{a.key} is set, but this file's client is not known to read it",
                                "If your client does honour it, tools run without asking you.",
                                "Remove the setting unless you rely on it.", a.where))
            continue
        severity = "low"
        if a.every:
            severity = "high" if {"exec", "write", "egress"} & set(caps) else "medium"
        confidence = "medium" if a.key.endswith('"approve"') else "high"
        if a.key == '"alwaysAllow"':
            detail += " Roo Code applies it only while MCP auto-approval is also switched on in its settings."
        out.append(_finding("LNT-C010", severity, confidence, s, title, detail,
                            "Remove the setting, or limit it to named tools that only read harmless data.", a.where))
    return out


def check_remote(s):
    out = []
    if s.kind != "remote":
        # `mcp-remote` bridges a local client to a remote server named in args.
        if any(re.match(r"mcp-remote(?:@|$)", a) for a in [s.command, *s.args]):
            for i, a in enumerate(s.args):
                out += _unencrypted(s, a, s.args_at(i))
        return out
    host_only = _host(s.url)
    out += _unencrypted(s, s.url, f"{s.pointer}/url")
    if host_only not in LOCAL_HOSTS and not s.auth_configured and not any(_auth_header(k) for k in s.headers):
        out.append(_finding("LNT-C005", "low", "low", s, "No credential header configured for a remote server",
                            "This may be fine if the client performs OAuth, which a config file cannot show. If the server is open, anyone who finds the URL can call its tools.",
                            "Confirm the server requires authentication.", f"{s.pointer}/url"))
    return out


def check_broad_paths(s, caps):
    out = []
    if "private_data" not in caps:
        return out
    for a, label in zip(s.args, scrub_args(s.args, s.command)):
        norm = a.replace("\\", "/").rstrip("/").lower() or "/"
        if norm in BROAD_ROOTS or HOME_DIR.match(norm) or norm.endswith("/.ssh") or norm.endswith("/.aws") or "/.ssh/" in norm or "/.aws/" in norm or norm.endswith("/.gnupg"):
            out.append(_finding("LNT-C007", "high", "medium", s, f"Broad or credential directory exposed: {label}",
                                "A file server rooted at a home or system directory, or at a credentials folder, lets the model read keys and tokens.",
                                "Point the server at the single project directory it needs.", s.args_at()))
    return out
