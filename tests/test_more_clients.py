"""Client formats added in 0.5.0: Zed, OpenCode and Crush.

The samples keep the shapes found in published documentation (listed in
docs/RESEARCH.md); every credential in them is made up.
"""
import contextlib, io, json, os, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from mcp_lantern import cli
from mcp_lantern.analyze import analyze
from mcp_lantern.htmlreport import to_html
from mcp_lantern.parse import NoServers, load_file
from mcp_lantern.redact import is_reference
from mcp_lantern.render import to_json, to_sarif, to_text

SECRET = "zx81-Plain-Made-Up-Value"

ZED = {"theme": "One Dark",
       "context_servers": {
           "filesystem": {"source": "custom", "command": "npx",
                          "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/dev/project"]},
           "remote": {"url": "https://mcp.example.com/mcp"}},
       "agent_servers": {"goose": {"type": "custom", "command": "goose", "args": ["acp"]}}}

ZED_NESTED = {"context_servers": {"cloud": {"source": "custom", "command": {
    "path": "/usr/local/bin/cloud-mcp", "args": ["--region", "eu"], "env": {"CLOUD_TOKEN": SECRET}}}}}

OPENCODE = {"$schema": "https://opencode.ai/config.json",
            "mcp": {
                "local": {"type": "local", "command": ["npx", "-y", "@upstash/context7-mcp", "--api-key", SECRET],
                          "environment": {"GITHUB_PERSONAL_ACCESS_TOKEN": SECRET}, "enabled": True},
                "remote": {"type": "remote", "url": "https://mcp.context7.com/mcp",
                           "headers": {"Authorization": "Bearer {env:MY_KEY}"}},
                "off": {"type": "local", "command": ["bun", "x", "my-mcp"], "enabled": False}}}

CRUSH = {"$schema": "https://charm.land/crush.json",
         "mcp": {"github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/",
                            "headers": {"Authorization": "Bearer ${GH_PAT:?set GH_PAT}"}},
                 "files": {"type": "stdio", "command": "node", "args": ["/srv/mcp.js"],
                           "env": {"API_TOKEN": "$(cat /run/secrets/mcp-token)"}, "disabled": True}}}


def write(data, name, folder=None):
    path = os.path.join(folder or tempfile.mkdtemp(), name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data if isinstance(data, str) else json.dumps(data, indent=2))
    return path


def load(data, name):
    return {s.name: s for s in load_file(write(data, name))}


def result(data, name):
    return analyze(load_file(write(data, name)))


def found(r, rule, server=None):
    return [f for f in r["findings"] if f["rule"] == rule and (server is None or f["server"] == server)]


def everything(r):
    return "".join((to_text(r), to_json(r), to_sarif(r), to_html(r)))


class Zed(unittest.TestCase):
    def test_context_servers_are_read_and_agent_servers_are_not(self):
        servers = load(ZED, "settings.json")
        self.assertEqual(sorted(servers), ["filesystem", "remote"])
        self.assertEqual(servers["remote"].kind, "remote")
        self.assertEqual(servers["filesystem"].args[1], "@modelcontextprotocol/server-filesystem")

    def test_comments_and_trailing_commas(self):
        text = '// user settings\n{"context_servers": {"a": {"command": "x", "args": [],},},}\n'
        self.assertEqual(list(load(text, "settings.json")), ["a"])

    def test_nested_command_object(self):
        s = load(ZED_NESTED, "settings.json")["cloud"]
        self.assertEqual((s.command, s.args), ("/usr/local/bin/cloud-mcp", ["--region", "eu"]))
        r = result(ZED_NESTED, "settings.json")
        finding = found(r, "LNT-C001")[0]
        self.assertIn("command.env.CLOUD_TOKEN", finding["title"])
        self.assertIn("/context_servers/cloud/command/env/CLOUD_TOKEN", finding["location"])
        self.assertNotIn(SECRET, everything(r))


class OpenCode(unittest.TestCase):
    def test_command_list_is_split(self):
        s = load(OPENCODE, "opencode.json")["local"]
        self.assertEqual(s.command, "npx")
        self.assertEqual(s.args[:2], ["-y", "@upstash/context7-mcp"])

    def test_package_is_checked_and_secrets_are_hidden_and_located(self):
        r = result(OPENCODE, "opencode.json")
        self.assertTrue(found(r, "LNT-C002", "local"))
        where = sorted(f["location"].split(" ", 1)[1] for f in found(r, "LNT-C001", "local"))
        self.assertEqual(where, ["/mcp/local/command/4",
                                 "/mcp/local/environment/GITHUB_PERSONAL_ACCESS_TOKEN"])
        self.assertNotIn(SECRET, everything(r))

    def test_env_reference_is_not_a_literal(self):
        self.assertEqual(found(result(OPENCODE, "opencode.json"), "LNT-C001", "remote"), [])

    def test_switched_off_forms(self):
        self.assertEqual(load(OPENCODE, "opencode.jsonc")["off"].disabled, "honoured")
        v2 = {"mcp": {"servers": {"a": {"type": "local", "command": ["x"], "disabled": True},
                                  "b": {"type": "remote", "url": "https://mcp.example.com/mcp"}}}}
        servers = load(v2, "opencode.json")
        self.assertEqual((servers["a"].disabled, servers["b"].disabled), ("honoured", ""))
        self.assertEqual(servers["a"].pointer, "/mcp/servers/a")

    def test_enabled_false_is_still_counted_for_other_clients(self):
        self.assertEqual(load(OPENCODE, "copy.json")["off"].disabled, "")


class Crush(unittest.TestCase):
    def test_references_and_disabled(self):
        servers = load(CRUSH, "crush.json")
        self.assertEqual(servers["files"].disabled, "honoured")
        self.assertEqual(found(result(CRUSH, ".crush.json"), "LNT-C001"), [])

    def test_echoed_literal_is_not_a_reference(self):
        self.assertFalse(is_reference("$(echo hunter2hunter2)"))
        self.assertFalse(is_reference("$(printf %s abcdef123456)"))
        self.assertTrue(is_reference("$(echo $API_KEY)"))
        self.assertTrue(is_reference("$(cat /run/secrets/token)"))
        data = {"mcp": {"a": {"type": "http", "url": "https://mcp.example.com/mcp",
                              "headers": {"Authorization": "$(echo " + SECRET + ")"}}}}
        r = result(data, "crush.json")
        self.assertTrue(found(r, "LNT-C001"))
        self.assertNotIn(SECRET, everything(r))


class SecretNamedHeaders(unittest.TestCase):
    def server(self, headers):
        return {"mcpServers": {"s": {"url": "https://mcp.example.com/mcp", "headers": headers}}}

    def test_literal_in_a_secret_named_header_is_reported(self):
        for name in ("CONTEXT7_API_KEY", "Context7-API-Key", "X-Goog-Api-Key", "X-Sentry-Token"):
            r = result(self.server({name: SECRET}), "mcp.json")
            self.assertEqual(len(found(r, "LNT-C001")), 1, name)
            self.assertEqual(found(r, "LNT-C005"), [], name)
            self.assertNotIn(SECRET, everything(r), name)

    def test_references_short_values_and_numbers_are_not_reported(self):
        for headers in ({"CONTEXT7_API_KEY": "${CONTEXT7_API_KEY}"}, {"X-Token-Mode": "oauth"},
                        {"X-Max-Tokens": "100000000"}, {"X-Region": "us-east-1"}):
            self.assertEqual(found(result(self.server(headers), "mcp.json"), "LNT-C001"), [], headers)


class Discovery(unittest.TestCase):
    def run_cli(self, home, here, extra_env=None):
        env = {"HOME": home, "USERPROFILE": home, "APPDATA": os.path.join(home, "Roaming"),
               "LOCALAPPDATA": os.path.join(home, "Local"), **(extra_env or {})}
        out, err = io.StringIO(), io.StringIO()
        before = os.getcwd()
        with mock.patch.dict(os.environ, env, clear=True):
            os.chdir(here)
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(["--discover", "--format", "json"])
            finally:
                os.chdir(before)
        return code, out.getvalue(), err.getvalue()

    def test_new_client_files_are_found(self):
        home, here = tempfile.mkdtemp(), tempfile.mkdtemp()
        one = lambda key, name: {key: {name: {"command": "x"}}}
        write(one("context_servers", "zed-user"), ".config/zed/settings.json", home)
        write(one("context_servers", "zed-windows"), "Roaming/Zed/settings.json", home)
        write(one("context_servers", "zed-project"), ".zed/settings.json", here)
        write(one("mcp", "oc-user"), ".config/opencode/opencode.json", home)
        write(one("mcp", "oc-project"), "opencode.jsonc", here)
        write(one("mcp", "oc-hidden"), ".opencode/opencode.json", here)
        write(one("mcp", "crush-user"), ".config/crush/crush.json", home)
        write(one("mcp", "crush-local"), "Local/crush/crush.json", home)
        write(one("mcp", "crush-project"), ".crush.json", here)
        code, out, err = self.run_cli(home, here)
        self.assertEqual(code, 0, err)
        names = sorted(s["name"] for s in json.loads(out)["servers"])
        self.assertEqual(names, sorted(["zed-user", "zed-windows", "zed-project", "oc-user", "oc-project",
                                        "oc-hidden", "crush-user", "crush-local", "crush-project"]))

    def test_settings_without_servers_are_skipped(self):
        home, here = tempfile.mkdtemp(), tempfile.mkdtemp()
        write({"theme": "One Dark"}, ".config/zed/settings.json", home)
        write({"mcp": {"x": {"command": "x"}}}, "crush.json", here)
        code, _, err = self.run_cli(home, here)
        self.assertEqual(code, 0)
        self.assertIn("skipped", err)


class Boundaries(unittest.TestCase):
    def test_an_unrelated_mcp_setting_is_not_a_server_list(self):
        with self.assertRaises(NoServers):
            load({"mcp": {"discovery": {"enabled": True}}, "context_servers": {}}, "settings.json")


if __name__ == "__main__":
    unittest.main()
