# Rules

## Flow rules (`src/mcp_lantern/flows.py`)

A rule fires when every role in it is provided by at least one enabled server. One server may provide several roles.

A server marked `"disabled": true` is left out of flows only in files whose client documents that flag (`cline_mcp_settings.json`, `mcp_settings.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json`, `opencode.json`, `opencode.jsonc`, `crush.json`, `.crush.json`). In a Codex `config.toml` or an OpenCode file, `enabled = false` does the same. Config checks still run on such servers. In any other file `"disabled": true` is counted and reported as `LNT-C009`.

| ID | Name | Severity | Needs |
| --- | --- | --- | --- |
| LNT-F001 | Lethal trifecta | high | untrusted_input + private_data + egress |
| LNT-F002 | Injected text can run commands | high | untrusted_input + exec |
| LNT-F003 | Private data can leave | medium | private_data + egress |
| LNT-F004 | Injected text can change data | medium | untrusted_input + write |

"Smallest fix" is exact for any number of servers: each active flow is broken by removing every server that provides one of its roles, and the smallest union over all such choices is reported.

## Grouping

With `--discover` (unless `--combined` or `--baseline` is given), or with `--per-client`, each client's servers are evaluated on their own, and the smallest fix is computed per client.

## Capabilities from a live tool list

`--live` maps tool names, parameter names and the `readOnlyHint` and `openWorldHint` annotations to capabilities (`src/mcp_lantern/infer.py`). A live list only adds capabilities to those from the catalog or the name. A read-only annotation stops a tool from counting as `write`. Servers describe themselves, so the result has medium confidence at most.

## Config checks (`src/mcp_lantern/checks.py`)

| ID | Checks | Severity |
| --- | --- | --- |
| LNT-C001 | Literal credentials in `env` (OpenCode `environment`), headers, args or URLs: known token formats, URL user info, or a secret-like flag, variable, key or header name with a non-reference value. Recognised values are hidden. | high / medium |
| LNT-C002 | `npx`/`uvx`/`uv tool run`/`pnpm dlx`/... package without one exact version (tags and ranges count as unpinned; a git source needs a version tag or commit; local paths are skipped); Docker image without tag or digest. `cmd /c npx ...` is read as `npx` | medium |
| LNT-C003 | Launch through a shell string, including combined flags such as `bash -lc` and PowerShell command switches (a plain `cmd /c npx ...` wrapper is not flagged); `curl ... | sh` | medium / high |
| LNT-C004 | Remote server over unencrypted HTTP or WebSocket (non-localhost), including one reached through `mcp-remote` | high |
| LNT-C005 | Remote server with no credential header: `Authorization`, `X-API-Key`, `API-Key`, `X-Auth-Token` or a secret-like name (may be OAuth) | low |
| LNT-C006 | Docker, Podman or nerdctl `run` with `--privileged`, `--cap-add ALL`/`SYS_ADMIN`/`SYS_MODULE`, `--pid=host`, engine socket mount, host root mount or host network | high / medium |
| LNT-C007 | File server rooted at a home/system directory or credentials folder | high |
| LNT-C008 | Server not in the catalog (capabilities unknown) | info |
| LNT-C009 | Server marked disabled in a file whose client is not known to honour the flag | info |
| LNT-C010 | Tools can run without a confirmation prompt: Gemini CLI `trust`, Kiro and Cline `autoApprove`, Roo Code `alwaysAllow`, Codex approval mode `approve` | high / medium / low / info |
| LNT-C011 | `--live` was asked for and the tool list could not be read | info |
| LNT-C012 | A live tool list suggests a capability that your annotation does not declare | medium (low confidence) |

`LNT-C010` severity: high when every tool is covered and the server is known or declared to have `egress`, `exec` or `write`; medium when every tool is covered otherwise; low for named tools; info when the file's client is not known to read the setting. Codex findings carry medium confidence because the documentation page lists the value `approve` without defining it. Roo Code also needs its global auto-approval setting on, which a config file does not show.

## Adding or correcting servers

Edit `catalog.json` or pass `--annotate`. Allowed capabilities: `untrusted_input`, `private_data`, `egress`, `exec`, `write`.
