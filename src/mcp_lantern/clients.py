"""Which client reads a configuration file, for analysing each client on its own."""
from __future__ import annotations

import os


def client_label(path):
    """The client that reads `path`, judged by its documented name or place.

    A file that matches no client is its own group, named by its path.
    """
    full = os.path.abspath(path).replace("\\", "/").lower()
    parts = full.split("/")
    name = parts[-1]
    parent = parts[-2] if len(parts) > 1 else ""
    custom = os.environ.get("OPENCODE_CONFIG")
    if custom and os.path.abspath(custom).replace("\\", "/").lower() == full:
        return "OpenCode"
    if name == "claude_desktop_config.json":
        return "Claude Desktop"
    if name in (".claude.json", ".mcp.json"):
        return "Claude Code"
    if name == "mcp.json" and parent == ".cursor":
        return "Cursor"
    if name == "config.toml":
        return "Codex"
    if name == "mcp.json" and (parent == ".vscode" or (parent == "user" and "/code" in full)):
        return "VS Code"
    if name == "mcp-config.json" and parent == ".copilot":
        return "Copilot CLI"
    if name == "cline_mcp_settings.json":
        return "Cline"
    if name == "settings.json" and parent == ".gemini":
        return "Gemini CLI"
    if name == "mcp_config.json" and parent == "windsurf":
        return "Windsurf"
    if full.endswith("/.kiro/settings/mcp.json"):
        return "Kiro"
    if name == "mcp_settings.json" or (name == "mcp.json" and parent == ".roo"):
        return "Roo Code"
    if name == "settings.json" and parent in ("zed", ".zed"):
        return "Zed"
    if name in ("opencode.json", "opencode.jsonc"):
        return "OpenCode"
    if name in ("crush.json", ".crush.json"):
        return "Crush"
    return path
