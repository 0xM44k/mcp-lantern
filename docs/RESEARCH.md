# Research record

Date: 2026-10-26. Method: web search plus page fetches through an automated tool. Search result pages gave titles and URLs only; the statements below come from pages that were actually fetched and summarised. I did not read Reddit threads directly (search surfaced only an aggregator snapshot), did not read GitHub repositories' source, and did not run any competing tool. Treat everything under "Inferred" as unverified.

## Observed in fetched pages

| Source | What it says | Used for |
| --- | --- | --- |
| [AppSec Santa, MCP server security audit 2026](https://appsecsanta.com/research/mcp-server-security-audit-2026) | 33 local MCP servers (433 tools) scanned with a pattern scanner: 27 detections, about 78% judged false positives after manual review. Genuine concerns were risky *capabilities* (filesystem search reaching `.ssh/` and `.aws/` plus code execution; arbitrary SQL) and open unauthenticated remote endpoints. Author calls for semantic analysis, least privilege and isolation. Small sample, public npm/GitHub servers only. | Decision to reason about capability combinations and report confidence, not match phrases |
| [Invariant Labs, Toxic flow analysis](https://invariantlabs.ai/blog/toxic-flow-analysis) | Models tools and their sequences; flags "toxic flows" such as the lethal trifecta (untrusted instructions, sensitive data, a way to leak). Preview via `uvx mcp-scan@latest`. Predictive, early preview, no published false-positive data. | Prior art. This project does **not** claim to invent the idea. |
| [CSA RiskRubric MCP Scanner draft spec](https://labs.cloudsecurityalliance.org/agentic/csa-research-note-riskrubric-mcp-scanner-spec-20260327/) | Draft client-side scanner spec with weighted domains and letter grades. Says existing tools lack standard scoring and auth/session coverage. | Chose *not* to use a single letter grade (a score hides which combination matters) |
| [Mailtrap, How to vet an MCP server](https://mailtrap.io/blog/mcp-server-security/) | Manual checklist: pin versions, keep tokens out of config files, least-privilege tokens, approval gates, restrict sensitive tools while processing untrusted content, watch capability drift. | Config-level checks |
| [FastMCP, MCP JSON configuration](https://gofastmcp.com/integrations/mcp-json-configuration) | stdio schema `mcpServers.<name>.{command,args,env}`; Claude Desktop and Cursor config locations. Did not document remote fields or VS Code's format. | Parser; remote and VS Code handling is therefore **inferred** and covered by tests I wrote, not by documentation |
| [Cloud Security Guy, portfolio projects](https://cloudsecurityguy.substack.com/p/stop-wasting-time-on-random-labs) | Author's opinion: projects tied to real job needs, with visible deliverables and a short walkthrough, beat generic labs. Not hiring-manager data. | Deliverables: README, report, walkthrough script |

## Checked for 0.3.0 (search result summaries, 2026-11)

| Source | What it says | Used for |
| --- | --- | --- |
| [Cline, adding and configuring servers](https://docs.cline.bot/mcp/adding-and-configuring-servers.md) | Settings file `cline_mcp_settings.json`; server entries carry `disabled`. | Disabled handling |
| [Roo Code, using MCP](https://docs.roocode.com/features/mcp/using-mcp-in-roo) | `.roo/mcp.json` and a global settings file; `"disabled": true` turns a server off. | Disabled handling |
| [Kiro, MCP configuration](https://kiro.dev/docs/mcp/configuration/) | `.kiro/settings/mcp.json`; `"disabled": true` disables a server without removing it. | Disabled handling |
| [Gemini CLI, MCP servers](https://www.geminicli.com/docs/tools/mcp-server) with an [integration example](https://razorpay.com/docs/mcp-server/integrations/gemini-cli) | `mcpServers` in `settings.json`; `httpUrl` names a remote HTTP server. | Remote URL field |

## Checked for 0.4.0 (2026-11)

| Source | How it was read | Used for |
| --- | --- | --- |
| [Codex, Model Context Protocol](https://learn.chatgpt.com/docs/extend/mcp.md) | page fetched | File places, server keys, `enabled`, approval mode values |
| openai/codex [issue 13476 (mirror)](https://upd.dev/openai/codex/issues/13476) and [pull 16632](https://github.com/openai/codex/pull/16632) | search summaries | What approval mode `approve` does (not defined on the documentation page) |
| [VS Code, MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration.md) | page fetched | `servers` and `mcpServers` formats, field names, Copilot user file |
| [Kiro, MCP configuration](https://kiro.dev/docs/mcp/configuration/) | page fetched | File places, `disabled`, `autoApprove` including `*` |
| [Gemini CLI, MCP servers](https://geminicli.com/docs/tools/mcp-server/) | search summary | `trust` skips every confirmation |
| [Roo Code, using MCP](https://docs.roocode.com/features/mcp/using-mcp-in-roo) | search summary | `Always allow` per tool and the global setting |
| [A Cline setup page by a third party](https://alperhankendi.github.io/Ctxo/docs/integrations/cline) | search summary | `autoApprove`; Cline settings file place |
| [Windsurf setup, Grafana documentation](https://grafana.com/docs/grafana/latest/developer-resources/mcp/clients/windsurf/) | search summary | `~/.codeium/windsurf/mcp_config.json`, `serverUrl` |

## Checked for 0.5.0 (2026-11)

| Source | How it was read | Used for |
| --- | --- | --- |
| [Zed, Model Context Protocol](https://zed.dev/docs/ai/mcp.md) | page fetched | `context_servers`, `command`, `args`, `env`, `url`, `headers` |
| [IONOS, connecting Zed](https://docs.ionos.com/cloud/ai/mcp-server/connect-to-an-ai-client/zed.md) | search summary | The nested `command.path` form |
| [Zed, configuring](https://git.secluded.site/zed/blob/v0.225.x/docs/src/configuring-zed.md?source=1) (mirror of the project docs) | search summary | Settings file places |
| [OpenCode, MCP servers](https://opencode.ai/docs/mcp-servers.md) and its [first layout](https://opencode.ai/v1/docs/mcp-servers.md) | page fetched; search summary | `mcp`, `mcp.servers`, list `command`, `environment`, `enabled`, `disabled`, `{env:NAME}` |
| [OpenCode, config locations](https://opencode.ai/v2/docs/config/) | search summary | File places, `OPENCODE_CONFIG` |
| [Crush README](https://raw.githubusercontent.com/charmbracelet/crush/main/README.md) | search summary | `mcp`, `disabled`, shell-style value expansion, file places |

The parser was also run on 596 distinct configuration examples taken from 20 public repositories (their configuration files and the JSON or TOML blocks in their documentation). Before 0.5.0, 550 were read; after it, 577. The 19 still rejected are fragments without a complete server, an empty server list, or invalid JSON in the source document.

Inferred, not confirmed from a source: the key name `alwaysAllow` in Roo Code files (the Roo documentation describes the checkbox; [Kilo Code](https://kilo.ai/docs/features/mcp/using-mcp-in-cli), a related client, documents the key); the per-system paths of the VS Code profile `mcp.json`; the `CODEX_HOME` variable, seen only in a user's issue report (`COPILOT_HOME` is in the VS Code reference). No client was run to produce sample files.

## Checked for 0.6.0 (2026-11-30)

| Source | How it was read | Used for |
| --- | --- | --- |
| [MCP changelog for 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog) | page fetched | Stateless protocol, `server/discover`, per-request metadata, result types |
| [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) | page fetched | Request headers, error replies, fallback to the older opening |
| MCP versioning and compatibility pages | search summaries | Probe-then-fallback behaviour over stdio |
| Package READMEs on npm and PyPI | downloaded from the registries | The `checked` entries in `catalog.json`, each naming package and version |

The stdio transport, 2025-11-25 lifecycle and 2026-07-28 tools pages were not fetched. The stand-in servers in `tests/` follow the sources above; no published server was run, so agreement with real implementations is unverified.

Catalog notes: the READMEs of `@supabase/mcp-server-supabase` and `@wonderwhy-er/desktop-commander` on npm held no usable description, and the AWS documentation and Shopify development servers' READMEs did not settle what they can reach. None of these was added or marked as checked. The `github` entry was compared with the older npm package, not with GitHub's current server.

## Gap this project targets

Existing tools either match text patterns (noisy), or require running a Python tool that inspects installed servers, or are vendor previews. A developer who just wants to know "given this exact config file, which combinations of my servers could let injected text lead to data leaving my machine, and what is the smallest change that stops it" has checklists, not an offline, deterministic answer. mcp-lantern is that: it works from the config, needs no network or code execution unless live mode is requested, explains each flow, and lets you try removals in a report before editing anything.

## Concept comparison (scored 1–5; my judgement, not measured)

| | Lantern (MCP config flow auditor) | Evidence locker (pentest report builder) | Repo secret-history auditor |
| --- | --- | --- | --- |
| Relevance to Maak (security, dev, MCP/agents) | 5 | 4 | 4 |
| Unmet need seen in research | 4 | 2 (PlexTrac, Dradis, Ghostwriter exist) | 2 (gitleaks, trufflehog exist) |
| Distinctiveness | 3 (toxic-flow prior art, offline what-if is the difference) | 2 | 1 |
| Safe to publish (defensive, own files only) | 5 | 4 | 4 |
| Buildable and testable here | 5 | 4 | 3 |
| Fits the "inspection" design language | 5 | 3 | 3 |

Decision: mcp-lantern. Its main risk is catalog accuracy (see Limits in the README).

## Inferred, not verified

- Whether mcp-scan sends data off the machine, and its exact false-positive rate.
- Whether the catalog's capabilities match each server's real tool list. Checked entries rest on READMEs, the others on package names and general knowledge.
