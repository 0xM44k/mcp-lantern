from __future__ import annotations

import argparse
import os
import shlex
import sys

from . import __version__
from . import live as livemod
from .analyze import analyze, assign_ids, load_annotations, worst_severity
from .flows import SEV_ORDER
from . import checks, diff as diffmod
from .htmlreport import to_html
from .parse import ConfigError, NoServers, load_file
from .redact import scrub_args, scrub_text
from .render import printable, to_json, to_sarif, to_text

# Well-known per-client locations. Only read when --discover is passed.
# Sources, and which of these are inferred, are listed in docs/RESEARCH.md.
def known_paths():
    home = os.path.expanduser("~")
    here = os.getcwd()
    appdata = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    code_user = [os.path.join(home, "Library", "Application Support", "Code", "User"),
                 os.path.join(appdata, "Code", "User") if appdata else "",
                 os.path.join(home, ".config", "Code", "User")]
    cands = [
        # Claude Desktop, Claude Code
        os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
        os.path.join(appdata, "Claude", "claude_desktop_config.json") if appdata else "",
        os.path.join(home, ".config", "Claude", "claude_desktop_config.json"),
        os.path.join(home, ".claude.json"),
        os.path.join(here, ".mcp.json"),
        # Cursor
        os.path.join(home, ".cursor", "mcp.json"),
        os.path.join(here, ".cursor", "mcp.json"),
        # Codex
        os.path.join(os.environ.get("CODEX_HOME") or os.path.join(home, ".codex"), "config.toml"),
        os.path.join(here, ".codex", "config.toml"),
        # VS Code and Copilot
        os.path.join(here, ".vscode", "mcp.json"),
        *[os.path.join(d, "mcp.json") for d in code_user if d],
        os.path.join(os.environ.get("COPILOT_HOME") or os.path.join(home, ".copilot"), "mcp-config.json"),
        # Cline (VS Code extension)
        *[os.path.join(d, "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json")
          for d in code_user if d],
        # Gemini CLI, Windsurf, Kiro, Roo Code
        os.path.join(home, ".gemini", "settings.json"),
        os.path.join(here, ".gemini", "settings.json"),
        os.path.join(home, ".codeium", "windsurf", "mcp_config.json"),
        os.path.join(home, ".kiro", "settings", "mcp.json"),
        os.path.join(here, ".kiro", "settings", "mcp.json"),
        os.path.join(here, ".roo", "mcp.json"),
        # Zed
        os.path.join(xdg, "zed", "settings.json"),
        os.path.join(appdata, "Zed", "settings.json") if appdata else "",
        os.path.join(here, ".zed", "settings.json"),
        # OpenCode
        *[os.path.join(folder, name)
          for folder in (os.path.join(xdg, "opencode"), here, os.path.join(here, ".opencode"))
          for name in ("opencode.json", "opencode.jsonc")],
        os.environ.get("OPENCODE_CONFIG", ""),
        # Crush
        os.path.join(xdg, "crush", "crush.json"),
        os.path.join(local, "crush", "crush.json") if local else "",
        os.path.join(here, "crush.json"),
        os.path.join(here, ".crush.json"),
    ]
    return [p for p in cands if p and os.path.isfile(p)]


def _same_file(path):
    return os.path.normcase(os.path.realpath(path))


def build_parser():
    p = argparse.ArgumentParser(prog="mcp-lantern", description="Audit MCP client configuration files. Reads files only, unless you name a server with --live.")
    p.add_argument("files", nargs="*", help="config files to audit (mcp.json, claude_desktop_config.json, .vscode/mcp.json, Codex config.toml ...)")
    p.add_argument("--discover", action="store_true", help="also read the well-known config locations that exist on this machine")
    p.add_argument("--annotate", metavar="FILE", help="JSON file declaring capabilities for servers lantern does not know")
    p.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    p.add_argument("-o", "--output", metavar="PATH", help="write to a file instead of stdout (required for html)")
    p.add_argument("--baseline", metavar="FILE", action="append", default=[], help="earlier config to compare against (repeatable). Reports newly introduced risk; with --fail-on, only new flows and findings count")
    p.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never", help="exit 1 if any flow or finding is at least this severe")
    grouping = p.add_mutually_exclusive_group()
    grouping.add_argument("--per-client", action="store_true", help="analyse each client's servers on their own (the default with --discover)")
    grouping.add_argument("--combined", action="store_true", help="analyse all servers as one session (the default without --discover)")
    live = p.add_argument_group("reading real tool lists (this starts or contacts the server)")
    live.add_argument("--live", metavar="NAME", action="append", default=[], help="start or contact this server and read its tool list (repeatable). No tool is called")
    live.add_argument("--pass-env", metavar="VAR", action="append", default=[], help="let live servers use this variable from your environment, including where the config refers to it (repeatable)")
    live.add_argument("--live-timeout", metavar="SECONDS", type=float, default=60.0, help="time allowed for each live server (default 60)")
    live.add_argument("--yes", action="store_true", help="do not ask before starting or contacting servers")
    p.add_argument("--version", action="version", version=f"mcp-lantern {__version__}")
    return p


def _describe(server, allowed):
    """What --live would do for one server, for the user to read before agreeing."""
    if server.kind == "remote":
        lines = [f"  [{server.ident}] contact: {scrub_text(server.url)}"]
        sent, skipped = livemod.remote_headers(server, allowed)
        if sent:
            lines.append(f"      headers sent: {', '.join(sorted(sent))}")
    else:
        command = [scrub_text(server.command), *scrub_args(server.args, server.command)]
        lines = [f"  [{server.ident}] start: {' '.join(shlex.quote(part) for part in command)}"]
        env, skipped = livemod.child_environment(server, allowed)
        try:
            program, reason = livemod.expand(server.command, allowed)
            if not reason:
                lines.append(f"      program file: {scrub_text(livemod.resolve_program(program, env.get('PATH')))}")
        except livemod.LiveError as e:
            lines.append(f"      {scrub_text(str(e))}")
        names = sorted(server.env)
        if names:
            lines.append(f"      variables set from the config: {', '.join(names)}")
    lines += [f"      left out: {s}" for s in skipped]
    for finding in checks.check_command_shape(server) + checks.check_remote(server):
        if finding["severity"] == "high":
            lines.append(f"      WARNING: {finding['title']}")
    return lines


def _read_live(servers, args):
    """{server id: tool list or error} for the servers named with --live, or None to stop."""
    assign_ids(servers)
    chosen = []
    for name in args.live:
        found = [s for s in servers if s.ident == name] or [s for s in servers if s.name == name]
        if len(found) != 1:
            why = "matches more than one server; use one of" if found else "is not a configured server; known"
            known = ", ".join(s.ident for s in (found or servers))
            print(printable(f"mcp-lantern: --live {name}: {why}: {known}"), file=sys.stderr)
            return None
        if found[0] not in chosen:
            chosen.append(found[0])
    allowed = tuple(args.pass_env)
    print("mcp-lantern will do this with your user's permissions:", file=sys.stderr)
    for server in chosen:
        for line in _describe(server, allowed):
            print(printable(line), file=sys.stderr)
    if allowed:
        print(printable(f"  your variables made available: {', '.join(allowed)}"), file=sys.stderr)
    print("Starting a server runs its code, including anything it downloads. Only the tool list is requested.",
          file=sys.stderr)
    if not args.yes:
        if not (sys.stdin and sys.stdin.isatty()):
            print("mcp-lantern: --live needs --yes when it cannot ask you. Nothing was started.", file=sys.stderr)
            return None
        sys.stderr.write("Continue? [y/N] ")
        sys.stderr.flush()
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            print("mcp-lantern: nothing was started.", file=sys.stderr)
            return None
    readings = {}
    for server in chosen:
        print(printable(f"mcp-lantern: reading the tool list of {server.ident}"), file=sys.stderr)
        try:
            readings[server.ident] = livemod.list_tools(server, allowed, args.live_timeout)
        except Exception as e:                           # never let a server's data reach a traceback
            reason = str(e) if isinstance(e, livemod.LiveError) else f"unexpected failure ({type(e).__name__})"
            message = _without_secrets(f"{server.ident}: {reason}", server, allowed)
            readings[server.ident] = {"error": message}
            print(f"mcp-lantern: {message}", file=sys.stderr)
    return readings


def _without_secrets(text, server, allowed):
    """A server's error text may repeat values it was given."""
    values = [*server.env.values(), *server.headers.values(), *(os.environ.get(v, "") for v in allowed)]
    for value in sorted(values, key=len, reverse=True):
        if len(value) >= 6:
            text = text.replace(value, "[hidden]")
    return printable(scrub_text(text))


def main(argv=None):
    try:
        try:
            return _run(argv)
        finally:
            sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away, as in `mcp-lantern ... | head`: stop quietly, and keep
        # the interpreter's last flush from raising again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


def _run(argv):
    args = build_parser().parse_args(argv)
    paths = list(args.files)
    discovered = []
    if args.discover:
        # One file reached twice (say, run from the home folder) must be read once.
        seen = {_same_file(p) for p in paths}
        for p in known_paths():
            if _same_file(p) not in seen:
                seen.add(_same_file(p))
                discovered.append(p)
        paths += discovered
    if not paths:
        print("mcp-lantern: give at least one config file, or use --discover.", file=sys.stderr)
        return 2
    if args.baseline and (args.per_client or args.live):
        print("mcp-lantern: --baseline cannot be combined with --per-client or --live", file=sys.stderr)
        return 2
    if not args.live and (args.pass_env or args.yes):
        print("mcp-lantern: --pass-env and --yes only apply with --live", file=sys.stderr)
        return 2
    if not 1 <= args.live_timeout <= 3600:
        print("mcp-lantern: --live-timeout must be between 1 and 3600 seconds", file=sys.stderr)
        return 2
    per_client = args.per_client or (args.discover and not args.combined and not args.baseline)
    servers, errors = [], []
    for path in paths:
        try:
            servers += load_file(path)
        except NoServers as e:
            # Settings files that were merely found often hold no servers at all.
            if path in discovered:
                print(f"mcp-lantern: skipped {e}", file=sys.stderr)
            else:
                errors.append(str(e))
        except ConfigError as e:
            errors.append(str(e))
    for e in errors:
        print(f"mcp-lantern: {e}", file=sys.stderr)
    if not servers:
        return 2
    try:
        annotations = load_annotations(args.annotate) if args.annotate else {}
    except (OSError, ValueError, RecursionError) as e:
        print(f"mcp-lantern: annotations: {e}", file=sys.stderr)
        return 2
    readings = {}
    if args.live:
        if args.format == "html" and not args.output:
            print("mcp-lantern: --format html needs -o PATH", file=sys.stderr)
            return 2
        readings = _read_live(servers, args)
        if readings is None:
            return 2
        errors += [r["error"] for r in readings.values() if "error" in r]
    result = analyze(servers, annotations, per_client=per_client, live=readings)
    change = None
    if args.baseline:
        if args.format in ("sarif", "html"):
            print("mcp-lantern: --baseline supports --format text or json only", file=sys.stderr)
            return 2
        base_servers = []
        for path in args.baseline:
            try:
                base_servers += load_file(path)
            except ConfigError as e:
                print(f"mcp-lantern: baseline: {e}", file=sys.stderr)
                return 2
        change = diffmod.compute_diff(analyze(base_servers, annotations), result)
        result["diff"] = change
    if args.format == "html":
        if not args.output:
            print("mcp-lantern: --format html needs -o PATH", file=sys.stderr)
            return 2
        body = to_html(result)
    elif args.format == "json":
        body = to_json(result)
    elif args.format == "sarif":
        body = to_sarif(result)
    else:
        body = to_text(result, color=sys.stdout.isatty() and not args.output)
        if change is not None:
            body += "\n" + diffmod.to_text(change)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(body)
        except OSError as e:
            print(f"mcp-lantern: cannot write {args.output}: {e.strerror}", file=sys.stderr)
            return 2
        print(f"mcp-lantern: wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(body if body.endswith("\n") else body + "\n")
    if args.fail_on != "never":
        worst = diffmod.worst_new_severity(change) if change is not None else worst_severity(result)
        if worst and SEV_ORDER[worst] <= SEV_ORDER[args.fail_on]:
            return 1
    return 1 if errors else 0
