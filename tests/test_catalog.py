"""The server catalog: every entry is well formed and matches the package it names."""
import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp_lantern.analyze import CAP_ORDER, classify, load_catalog
from mcp_lantern.parse import Server

CATALOG = load_catalog()


def server(command="", args=(), url="", name="s"):
    return Server(name=name, source="mcp.json", pointer="/mcpServers/s", kind="remote" if url else "stdio",
                  command=command, args=list(args), url=url)


def match(**kw):
    return classify(server(**kw), CATALOG, {})


# One launch line per entry, written the way the package is normally started.
LAUNCHES = {
    "filesystem": dict(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]),
    "fetch": dict(command="uvx", args=["mcp-server-fetch"]),
    "github": dict(command="npx", args=["-y", "@modelcontextprotocol/server-github"]),
    "gitlab": dict(command="npx", args=["-y", "@modelcontextprotocol/server-gitlab"]),
    "git": dict(command="uvx", args=["mcp-server-git", "--repository", "."]),
    "postgres-mcp-pro": dict(command="uvx", args=["postgres-mcp", "--access-mode=unrestricted"]),
    "postgres": dict(command="npx", args=["-y", "@modelcontextprotocol/server-postgres"]),
    "sqlite": dict(command="uvx", args=["mcp-server-sqlite", "--db-path", "app.db"]),
    "mysql": dict(command="npx", args=["-y", "mcp-server-mysql"]),
    "mongodb": dict(command="npx", args=["-y", "mongodb-mcp-server", "--readOnly"]),
    "elasticsearch": dict(command="npx", args=["-y", "@elastic/mcp-server-elasticsearch"]),
    "puppeteer": dict(command="npx", args=["-y", "@modelcontextprotocol/server-puppeteer"]),
    "playwright": dict(command="npx", args=["@playwright/mcp@latest"]),
    "chrome-devtools": dict(command="npx", args=["-y", "chrome-devtools-mcp@latest"]),
    "slack": dict(command="npx", args=["-y", "@modelcontextprotocol/server-slack"]),
    "gmail": dict(command="npx", args=["gmail-mcp"]),
    "atlassian": dict(command="uvx", args=["mcp-atlassian"]),
    "desktop-commander": dict(command="npx", args=["-y", "@wonderwhy-er/desktop-commander"]),
    "shell": dict(command="npx", args=["shell-mcp"]),
    "docker": dict(command="uvx", args=["mcp-server-docker"]),
    "kubernetes": dict(command="npx", args=["-y", "kubernetes-mcp-server@latest"]),
    "aws-api": dict(command="uvx", args=["awslabs.aws-api-mcp-server@latest"]),
    "azure": dict(command="npx", args=["-y", "@azure/mcp@latest", "server", "start"]),
    "heroku": dict(command="npx", args=["-y", "@heroku/mcp-server"]),
    "hubspot": dict(command="npx", args=["-y", "@hubspot/mcp-server"]),
    "brave-search": dict(command="npx", args=["-y", "@brave/brave-search-mcp-server"]),
    "duckduckgo": dict(command="uvx", args=["duckduckgo-mcp-server"]),
    "firecrawl": dict(command="npx", args=["-y", "firecrawl-mcp"]),
    "tavily": dict(url="https://mcp.tavily.com/mcp/"),
    "exa": dict(url="https://mcp.exa.ai/mcp"),
    "markitdown": dict(command="uvx", args=["markitdown-mcp"]),
    "context7": dict(command="npx", args=["-y", "@upstash/context7-mcp"]),
    "figma": dict(command="npx", args=["-y", "figma-developer-mcp", "--stdio"]),
    "memory": dict(command="npx", args=["-y", "@modelcontextprotocol/server-memory"]),
    "sequential-thinking": dict(command="npx", args=["-y", "@modelcontextprotocol/server-sequential-thinking"]),
    "time": dict(command="uvx", args=["mcp-server-time"]),
    "everything": dict(command="npx", args=["-y", "@modelcontextprotocol/server-everything"]),
    "notion": dict(command="npx", args=["-y", "@notionhq/notion-mcp-server"]),
    "linear": dict(url="https://mcp.linear.app/mcp"),
    "sentry": dict(command="npx", args=["-y", "@sentry/mcp-server"]),
}


class Entries(unittest.TestCase):
    def test_entries_are_well_formed(self):
        ids = [e["id"] for e in CATALOG["servers"]]
        self.assertEqual(len(ids), len(set(ids)))
        for entry in CATALOG["servers"]:
            with self.subTest(entry["id"]):
                self.assertTrue(entry["match"])
                self.assertEqual(entry["match"], [m.lower() for m in entry["match"]])
                self.assertEqual(entry["caps"], [c for c in CAP_ORDER if c in entry["caps"]])
                self.assertIn(entry["confidence"], ("medium", "low"))
                self.assertTrue(entry["note"])

    def test_medium_confidence_needs_a_checked_source(self):
        for entry in CATALOG["servers"]:
            if entry["confidence"] == "medium" or "checked" in entry:
                with self.subTest(entry["id"]):
                    self.assertTrue(entry["checked"]["source"])
                    datetime.date.fromisoformat(entry["checked"]["date"])

    def test_every_entry_is_reached_by_its_own_launch_line(self):
        self.assertEqual(sorted(LAUNCHES), sorted(e["id"] for e in CATALOG["servers"]))
        for expected, launch in LAUNCHES.items():
            with self.subTest(expected):
                self.assertEqual(match(**launch)["catalog_id"], expected)

    def test_similar_names_stay_apart(self):
        cases = {"mcp-server-git": "git", "@modelcontextprotocol/server-github": "github",
                 "@modelcontextprotocol/server-gitlab": "gitlab", "crystaldba/postgres-mcp": "postgres-mcp-pro",
                 "@modelcontextprotocol/server-postgres": "postgres"}
        for package, expected in cases.items():
            with self.subTest(package):
                self.assertEqual(match(command="npx", args=[package])["catalog_id"], expected)


class Judgements(unittest.TestCase):
    def test_the_test_server_is_not_treated_as_harmless(self):
        caps = match(**LAUNCHES["everything"])["caps"]
        self.assertEqual(caps, ["untrusted_input", "private_data", "egress"])

    def test_servers_that_hold_or_reach_private_data_say_so(self):
        for key in ("memory", "playwright", "chrome-devtools", "markitdown", "firecrawl"):
            with self.subTest(key):
                self.assertIn("private_data", match(**LAUNCHES[key])["caps"])

    def test_only_servers_that_run_code_here_carry_exec(self):
        # Remote execution (pods, dynos) is described in the note instead.
        for key in ("kubernetes", "heroku", "aws-api"):
            with self.subTest(key):
                self.assertNotIn("exec", match(**LAUNCHES[key])["caps"])


if __name__ == "__main__":
    unittest.main()
