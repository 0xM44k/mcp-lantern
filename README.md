# mcp-lantern

An auditor for MCP client configuration. Point it at your `mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, Codex `config.toml`, Zed `settings.json` or `opencode.json`, and it answers one question: **which combinations of the servers I have configured could let injected text lead to my data leaving, and what is the smallest change that stops it?**

By default it only reads files: it starts nothing, contacts nothing and makes no network requests. An optional [live mode](#reading-real-tool-lists) reads the real tool list of a server you name. It is pure Python (3.9 or newer) with no dependencies, and hides the credentials it recognises from every output (see [Limits](#limits)).

![HTML report, dark theme](docs/report-dark.png)

## Why combinations

Most advice on MCP safety is a manual checklist, and pattern scanners are noisy: one 2026 audit of 33 servers judged roughly 78% of a pattern scanner's detections to be false positives. The larger risk is usually a combination: one server that reads text other people write, one that reads your private data and one that can send data out. mcp-lantern models that combination and lets you try removals before you edit anything.

The idea is not new. Invariant Labs (now part of Snyk) describes the same family of analysis as toxic flows. This project's contribution is a small, deterministic tool that works from the config file, explains each finding with a fix, produces an interactive what-if report and writes SARIF for CI. Sources are in [docs/RESEARCH.md](docs/RESEARCH.md).

## Install and run

```bash
pip install git+https://github.com/0xM44k/mcp-lantern
```

```bash
mcp-lantern path/to/mcp.json          # text report
mcp-lantern --discover                # read the client config files found on this machine
mcp-lantern ~/.codex/config.toml      # Codex (TOML; needs Python 3.11 or newer)
mcp-lantern mcp.json --format html -o lantern-report.html
mcp-lantern mcp.json --format sarif -o lantern.sarif --fail-on high    # CI gate
mcp-lantern mcp.json --annotate annotations.json                       # declare your own servers
mcp-lantern mcp.json --baseline last-month.json --fail-on medium       # gate only on new risk
```

From a clone of this repository, `mcp-lantern examples/risky.mcp.json --format html -o report.html` gives a report to experiment with: untick servers and watch the flows change.

Exit codes: `0` clean or below the `--fail-on` threshold, `1` threshold met or a file could not be read, `2` usage error or nothing could be parsed.

## What it checks

Each server is given capabilities: `untrusted_input`, `private_data`, `egress`, `exec` and `write`. Four flow rules combine them across servers, for example untrusted input with private data and a way out. Further checks cover the configuration itself: literal credentials, unpinned packages, shell launch strings, unencrypted remote servers, privileged containers, overly broad file access and tools allowed to run without asking. All rules are listed in [docs/RULES.md](docs/RULES.md).

Capabilities come from, in order of preference:

1. your own declaration (`--annotate`),
2. a catalog of 40 well-known servers, 33 of them compared with the package's published README ([catalog.json](src/mcp_lantern/catalog.json) records which version and when),
3. words in the server's name, marked as low confidence.

A server that matches none of these is reported as unknown.

### Clients analysed separately

With `--discover`, each client (Claude Desktop, Cursor, Codex and so on) is analysed on its own, because servers configured in different clients do not share a session. `--combined` analyses everything as one session, and `--per-client` applies the separate analysis to files you name. `--baseline` always compares the combined view.

### Files it reads

| Client | File | Switched-off servers | Run-without-asking settings |
| --- | --- | --- | --- |
| Claude Desktop, Claude Code | `claude_desktop_config.json`, `~/.claude.json`, `.mcp.json` | counted and reported | none read |
| Cursor | `.cursor/mcp.json` | counted and reported | none read |
| VS Code, Copilot | `.vscode/mcp.json`, profile `mcp.json`, `~/.copilot/mcp-config.json` | counted and reported | none read |
| Codex | `~/.codex/config.toml`, `.codex/config.toml` | `enabled = false` | approval mode `approve` |
| Gemini CLI | `.gemini/settings.json` | counted and reported | `trust` |
| Cline | `cline_mcp_settings.json` | `disabled` | `autoApprove` |
| Roo Code | `.roo/mcp.json`, `mcp_settings.json` | `disabled` | `alwaysAllow` |
| Kiro | `.kiro/settings/mcp.json` | `disabled` | `autoApprove` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | counted and reported | none read |
| Zed | `~/.config/zed/settings.json`, `%APPDATA%\Zed\settings.json`, `.zed/settings.json` (`context_servers`) | counted | none read |
| OpenCode | `opencode.json` or `.jsonc` in `~/.config/opencode/`, the project or `.opencode/` (`mcp`) | `enabled = false`, `disabled` | none read |
| Crush | `crush.json`, `.crush.json`, `~/.config/crush/crush.json` (`mcp`) | `disabled` | none read |

"None read" means this tool looks for no such setting there, not that the client has none. A run-without-asking key found in a file whose client is not known to read it is listed as information.

## Reading real tool lists

A catalog can only guess. `--live` asks the server itself:

```bash
mcp-lantern mcp.json --live notes
mcp-lantern mcp.json --live github --pass-env GITHUB_TOKEN --live-timeout 120
```

**Starting a local server runs its code, including anything its launcher downloads.** Use it only for servers you would run anyway. Before doing anything, mcp-lantern prints the command or URL, the program file it resolved and the names of the variables and headers it will pass, then asks. Without a terminal it does nothing unless `--yes` is given.

What it does:

- Sends discovery requests and `tools/list`, following pages. It never calls a tool.
- Speaks both the stateless protocol of the 2026-07-28 revision and the earlier `initialize` handshake, over stdio and Streamable HTTP.
- Starts a local server in an empty temporary folder, with a short list of basic variables plus those in the config. Your other variables, including ones the config refers to, are passed only if named with `--pass-env`.
- Finds programs only in absolute `PATH` folders, never in the current folder.
- Contacts remote servers over HTTPS, or plain HTTP on this machine only, and follows no redirects.
- Limits time, reply size, pages and tool count.

Tool names, parameter names and annotations are then mapped to capabilities. The result only adds to what the catalog or the name suggested; a server cannot talk its way to a smaller set. Where you declared the capabilities yourself, your declaration stays and any disagreement is reported.

## How it was tested

- 156 unit tests cover parsing, each check, secret hiding, the catalog, per-client analysis and live mode. Codex tests need Python 3.11 or newer.
- The report recomputes flows in the browser. A parity check compares it with the Python code for every on/off combination of the example servers, in both views.
- The config parser was run on 596 configuration examples from 20 public repositories and read 577. The other 19 are fragments without a complete server, empty server lists or invalid JSON.
- Live mode is tested against small stand-in servers written for the tests from the protocol description, covering both protocol styles and misbehaving servers. **It has not yet been run against published MCP servers.**

## Limits

- **Capabilities are judgements.** The catalog reflects READMEs on one date, not each server's code, and a later version may differ. Live mode reads what a server says about itself, matched on names; it does not show what a tool really does.
- **Unknown does not mean safe.** Unknown servers contribute no capabilities until you declare them.
- **Token scope is invisible.** A GitHub server's real reach depends on the token's permissions, which a config file does not show.
- **A flagged flow is a possibility, not an attack.** It needs someone to place instructions where the model reads them.
- **Secret hiding relies on clues.** Known token formats, URL user info and queries, secret-named flags, variables, JSON keys and headers are hidden. A secret with none of those clues, such as a random URL path segment or the value of a short option like `-p`, is shown as written. Check a report before sharing it.
- **Live mode:** a relative path in a command does not resolve, because the server starts in an empty folder. A server that exits at the first request is started a second time. On Windows, a process the server leaves running after it exits is not tracked. The older HTTP+SSE transport and sign-in flows such as OAuth are not supported.
- Tool descriptions are not analysed, there is no runtime monitoring, and server code is not reviewed.
- OAuth cannot be seen in a config, so the "no credential header" finding has low confidence.
- A server is treated as switched off only in the files listed in [docs/RULES.md](docs/RULES.md). Other switches, such as Gemini CLI's allow and exclude lists, are not read.
- Each file is read on its own. Settings that one file overrides in another are not merged.
- Zed servers installed as extensions have no command or URL in the settings file, so they are not listed. Settings in Zed, OpenCode and Crush that allow tools for the whole client are not read.
- Codex, Zed, OpenCode and Crush support follows documentation and published examples, not files written by those programs. The Codex fields were compared with OpenAI's field list for `[mcp_servers.<name>]` on 2 December 2026.

## Still to do

- Check the Codex reader against files written by the Codex command line.
- Run live mode against a range of published servers and record the differences from the catalog.

## Development

```bash
python -m unittest discover -s tests
python tests/parity_browser.py          # optional; needs Playwright
```

Design and accessibility notes are in [docs/DESIGN.md](docs/DESIGN.md), and a short demonstration script in [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md). Security reporting is described in [SECURITY.md](SECURITY.md).

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
