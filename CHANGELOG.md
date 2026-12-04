# Changelog

## 0.6.1 — 2026-12
- Codex: variables forwarded with `env_vars` (names, or tables with `name` and `source`) are now listed as environment references of the server, so the checks that look at what a server is given see them.
- Codex: a literal `client_secret` in a server's `oauth` table is reported under `LNT-C001`, value hidden. A reference such as `${CLIENT_SECRET}` is not. A server with an `oauth` table or an `auth` setting no longer gets the low-confidence "no credential header" finding.

## 0.6.0 — 2026-11
New:

- Live mode. `--live NAME` starts or contacts a named server, reads its tool list and adds the capabilities it suggests. It asks first, never calls a tool, and passes your variables only when named with `--pass-env`. Speaks the 2026-07-28 protocol and the earlier `initialize` handshake, over stdio and Streamable HTTP. New findings `LNT-C011` and `LNT-C012`.
- Per-client analysis. `--discover` now analyses each client's servers on their own; `--combined` restores the single view, and `--per-client` applies the split to named files. The HTML report groups servers, flows and fixes by client.
- The catalog grew from 24 to 40 servers. 33 entries were compared with the package's README and record which version.

Changed capability judgements, which can add findings to an unchanged config:

- `server-everything` was listed as harmless; its README describes a tool that returns environment variables and one that fetches a URL.
- `server-memory`, Playwright and MarkItDown now count as holding or reaching private data.
- Postgres MCP Pro (`postgres-mcp`) now counts as able to write, as it can unless started in restricted mode.
- `@sentry/mcp-server` was not matched; it is now.

44 new tests (156 total).

## 0.5.0 — 2026-11
Found by running the parser on configuration examples from 20 public repositories.

- Reads Zed (`context_servers`), OpenCode (`mcp`) and Crush (`mcp`) configurations; `--discover` finds their files.
- A `command` written as a list is split into program and arguments. Before, the whole list was treated as the program name, so version pinning and argument checks missed it and a credential in the list could be printed in the report.
- OpenCode `environment` variables are checked like `env`.
- A literal value in a secret-named header such as `CONTEXT7_API_KEY` is now reported, and such a header counts as a credential header.
- `{env:NAME}`, `{file:path}` and `$(command)` values are treated as references, not literal credentials. A command that only echoes fixed text still counts as literal.
- Piping the output into a command that stops reading early, such as `head`, ended in a Python traceback. On Linux and macOS it now exits quietly with status 141.
- Packaging uses the current licence format (building from source needs setuptools 77 or newer). Tests now also run on Python 3.14.
- 16 new tests (112 total).

## 0.4.0 — 2026-11
- Reads Codex `config.toml` (user and project), including token variables, header settings and `enabled = false`. Needs Python 3.11 or newer; older versions report the file as not checked.
- New check `LNT-C010`: servers whose tools can run without a confirmation prompt.
- `--discover` also finds Codex, Gemini CLI, Windsurf, Kiro, Roo Code, Cline, Copilot and VS Code profile files.
- `--discover` reads each file once; running it from the home folder used to count some servers twice.
- A file found by `--discover` that defines no server is now noted and skipped instead of failing the run. A file you name still fails.
- HTML report: switched-off servers are shown with a dashed outline and struck-through name; the faded style failed contrast.
- 25 new tests (96 total).

## 0.3.0 — 2026-11
Fixes from a review of 0.2.1. Several of these let a risky configuration pass without a finding.

- Checks now cover `bash -lc` and other combined shell flags, PowerShell command switches, `ws://` and `mcp-remote` to plain HTTP, Podman and nerdctl, `--cap-add ALL`/`SYS_ADMIN`/`SYS_MODULE` and `--pid=host`.
- `docker container run` and `docker compose` no longer produce a made-up image finding.
- `bearer`, `token` and `basic` header values that point at a variable are no longer reported as literal credentials.
- Gemini CLI's `httpUrl` is read as a remote server.
- `"disabled": true` leaves a server out of flows in Cline, Roo Code and Kiro files; elsewhere it is counted and reported (`LNT-C009`).
- "Smallest fix" is exact for any number of servers, in the CLI and in the HTML report.
- Control characters in server names are shown escaped in text output; a malformed annotation file gives an error instead of a traceback; a credential in a URL is located at `url`.
- Recognises AWS temporary key ids, GitLab, Hugging Face, npm and Stripe live keys.
- 17 new tests (71 total); the browser parity check also compares the "smallest fix" logic.

## 0.2.1 — 2026-11
Security fix: credentials passed in `args` or URLs (connection strings, `--api-key VALUE`, `docker -e`, URL user info, headers, fragments) appeared in HTML, JSON and diff output. They are now hidden. Rotate any credential in a report you shared from an earlier version.

- `LNT-C001` now also reports literal credentials in arguments and URL user info.
- Pinning: runner options that take a value are skipped, `uv tool run` is covered, tags and ranges no longer count as pins, local paths are ignored, and `cmd /c npx` is read as `npx`.
- Docker: `docker.exe`, options with values, `--privileged=true` and `--mount source=/` are handled.
- Home directories such as `/home/name` and drive roots are reported as broad.
- `--baseline` no longer hides a second problem under a rule that already had one.
- Unreadable, non-UTF-8 or deeply nested input and unwritable output give an error message instead of a traceback; parse errors report the right line after block comments.
- 22 new tests (54 total).
## 0.2.0 — 2026-11
- Added `--baseline FILE`: compare against an earlier config and report newly introduced or cleared flows and findings; `--fail-on` then applies to new risk only.
- 5 new tests (32 total).

## 0.1.0 — 2026-10
Initial release. See the README for features and limits.
