"""No credential written in a config may reappear in any output.

All values are made up. Each case is a way real MCP configs carry credentials
outside the `env` block.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from mcp_lantern import diff as diffmod
from mcp_lantern.analyze import analyze
from mcp_lantern.htmlreport import to_html
from mcp_lantern.parse import load_file
from mcp_lantern.render import to_json, to_sarif, to_text

S = "Zq9fake"  # every fake credential contains this marker

CASES = {
    "connection string": ["-y", "pg@1.0.0", f"postgresql://admin:{S}Pg1@db.internal:5432/prod"],
    "flag then value": ["-y", "pkg@1.0.0", "--api-key", f"{S}Flag2"],
    "flag=value": ["-y", "pkg@1.0.0", f"--password={S}Eq3"],
    "docker -e": ["run", "-i", "-e", f"API_TOKEN={S}Docker4", "img:1.0"],
    "docker -e other name": ["run", "-i", "--env", f"SETTING={S}Docker5", "img:1.0"],
    "docker --env=": ["run", f"--env=API_KEY={S}Docker6", "img:1.0"],
    "package URL userinfo": [f"git+https://oauth2:{S}Git7@github.com/o/r"],
    "header flag": ["-y", "mcp-remote@0.1.0", "https://x.example/mcp", "--header", f"Authorization: Bearer {S}Hdr8"],
    "custom header flag": ["-y", "mcp-remote@0.1.0", "https://x.example/mcp", "--header", f"X-Custom: {S}Hdr9"],
    "header without space": ["-y", "mcp-remote@0.1.0", f"--header=Authorization:Bearer {S}Hdr10"],
    "header in shell string": ["-c", f"curl -H 'Authorization: Bearer {S}Sh11' https://x.example"],
    "flag in shell string": ["-c", f"server --token {S}Sh12"],
    "query in argument": ["-y", "mcp-remote@0.1.0", f"https://x.example/mcp?token={S}Q13"],
    "key=value text": ["-y", "pkg@1.0.0", f"Server=db;User=a;Password={S}Odbc14;"],
    "personal access token flag": ["-y", "pkg@1.0.0", "--pat", f"{S}Pat21"],
    "bearer flag": ["-y", "pkg@1.0.0", "--bearer", f"{S}Bear22"],
    "basic auth flag": ["-y", "pkg@1.0.0", "--auth", f"admin:{S}Auth23"],
    "JSON header argument": ["-y", "pkg@1.0.0", "--headers", json.dumps({"Authorization": f"Bearer {S}Json24"})],
    "JSON config argument": ["-y", "pkg@1.0.0", "--config", json.dumps({"password": f"{S}Json25"})],
    "curl basic auth in shell string": ["-c", f"curl -u admin:{S}Curl26 https://x.example"],
}
URLS = {
    "url userinfo": f"https://alice:{S}Url15@example.com/mcp",
    "url token only userinfo": f"https://{S}Url16@example.com/mcp",
    "url query": f"https://example.com/mcp?access_token={S}Url17",
    "url fragment": f"https://example.com/mcp#access_token={S}Url18",
    "url password containing at": f"https://u:p@{S}Url19@example.com/mcp",
}


def config(spec):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "mcp.json")
    with open(p, "w") as fh:
        json.dump({"mcpServers": {"s": spec}}, fh)
    return p


def every_output(path):
    r = analyze(load_file(path))
    base = analyze(load_file(config({"command": "old"})))
    r_diff = dict(r, diff=diffmod.compute_diff(base, r))
    return "".join([to_text(r), to_json(r), to_sarif(r), to_html(r), to_json(r_diff),
                    diffmod.to_text(r_diff["diff"]),
                    diffmod.to_text(diffmod.compute_diff(r, base))])


class NoLeaks(unittest.TestCase):
    def test_arguments(self):
        for name, args in CASES.items():
            command = "docker" if name.startswith("docker") else "bash" if "shell" in name else "npx"
            if name == "package URL userinfo":
                command = "uvx"
            with self.subTest(name):
                self.assertNotIn(S, every_output(config({"command": command, "args": args})))

    def test_urls(self):
        for name, url in URLS.items():
            with self.subTest(name):
                self.assertNotIn(S, every_output(config({"url": url})))

    def test_long_input_is_handled_quickly(self):
        started = time.monotonic()
        for blob in ("a" * 40000, "a." * 20000, "a://" * 10000, "-u " * 8000 + "curl ", "x@1." + "1." * 10000 + "!"):
            every_output(config({"command": "npx", "args": [blob]}))
            every_output(config({"command": "bash", "args": ["-c", blob]}))
        self.assertLess(time.monotonic() - started, 30)

    def test_credential_in_command_string(self):
        self.assertNotIn(S, every_output(config({"command": f"server --api-key={S}Cmd20"})))

    def test_harmless_arguments_stay_readable(self):
        args = ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/srv/docs", "--token-file", "/run/t",
                "--api-key", "${API_KEY}", "https://auth.example.com:443/mcp", "-e", "NAME=${VALUE}"]
        launch = analyze(load_file(config({"command": "npx", "args": args})))["servers"][0]["launch"]
        self.assertEqual(launch, "npx " + " ".join(args))

    def test_settings_that_only_sound_secret_stay_readable(self):
        args = ["-y", "pkg@1.0.0", "--max-tokens", "4096", "--max-tokens=8000", "--use-token", "true",
                "--credentials", "~/.config/app/creds.json", "--token-url", "https://a.example/oauth/token",
                "--secrets-dir", "./secrets", "--auth", "oauth", "git@github.com:org/repo.git"]
        r = analyze(load_file(config({"command": "npx", "args": args})))
        self.assertEqual(r["servers"][0]["launch"], "npx " + " ".join(args))
        self.assertNotIn("LNT-C001", {f["rule"] for f in r["findings"]})

    def test_literal_credentials_in_arguments_are_reported(self):
        for name in ("connection string", "flag then value", "flag=value", "docker -e", "header flag"):
            command = "docker" if name.startswith("docker") else "npx"
            with self.subTest(name):
                r = analyze(load_file(config({"command": command, "args": CASES[name]})))
                self.assertTrue([f for f in r["findings"] if f["rule"] == "LNT-C001"], r["findings"])

    def test_references_are_not_reported(self):
        args = ["-y", "pkg@1.0.0", "--api-key", "${API_KEY}", "postgresql://u:${PGPASSWORD}@h/db",
                "--header", "Authorization: Bearer ${TOKEN}"]
        r = analyze(load_file(config({"command": "npx", "args": args})))
        self.assertEqual([f["title"] for f in r["findings"] if f["rule"] == "LNT-C001"], [])


if __name__ == "__main__":
    unittest.main()
