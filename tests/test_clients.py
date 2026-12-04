"""Client formats added in 0.4.0: Codex TOML, approval settings and discovery.

The Codex samples follow the examples in the official documentation listed in
docs/RESEARCH.md. They were not produced by running Codex.
"""
import contextlib, io, json, os, random, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from mcp_lantern import cli, parse
from mcp_lantern.analyze import analyze
from mcp_lantern.htmlreport import to_html
from mcp_lantern.parse import ConfigError, NoServers, load_file
from mcp_lantern.render import to_json, to_sarif, to_text

FAKE_GH = "ghp_" + "a1B2" * 9
HAS_TOML = parse.tomllib is not None

DOC_EXAMPLES = '''
mcp_oauth_callback_port = 5555

[mcp_servers.context7]
command = "npx"
args = ["-y", "@upstash/context7-mcp"]
env_vars = ["LOCAL_TOKEN"]

[mcp_servers.context7.env]
MY_ENV_VAR = "MY_ENV_VALUE"

[mcp_servers.figma]
url = "https://mcp.figma.com/mcp"
bearer_token_env_var = "FIGMA_OAUTH_TOKEN"
http_headers = { "X-Figma-Region" = "us-east-1" }

[mcp_servers.chrome_devtools]
url = "http://localhost:3000/mcp"
enabled_tools = ["open", "screenshot"]
disabled_tools = ["screenshot"] # applied after enabled_tools
default_tools_approval_mode = "prompt"
startup_timeout_sec = 20
enabled = true

[mcp_servers.chrome_devtools.tools.open]
approval_mode = "approve"
output_token_limit = 30000

[plugins."sample@test".mcp_servers.sample]
enabled = true
'''


def write(text, name="config.toml", folder=None):
    path = os.path.join(folder or tempfile.mkdtemp(), name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def result(text, name="config.toml"):
    return analyze(load_file(write(text, name)))


def from_json(servers, name="mcp.json"):
    return result(json.dumps({"mcpServers": servers}), name)


def found(r, rule):
    return [f for f in r["findings"] if f["rule"] == rule]


def everything(r):
    return "".join((to_text(r), to_json(r), to_sarif(r), to_html(r)))


@unittest.skipUnless(HAS_TOML, "needs tomllib (Python 3.11+)")
class Codex(unittest.TestCase):
    def test_documented_examples_are_read(self):
        servers = {s.name: s for s in load_file(write(DOC_EXAMPLES))}
        self.assertEqual(sorted(servers), ["chrome_devtools", "context7", "figma"])
        c = servers["context7"]
        self.assertEqual((c.kind, c.command, c.args, c.env),
                         ("stdio", "npx", ["-y", "@upstash/context7-mcp"], {"MY_ENV_VAR": "MY_ENV_VALUE", "LOCAL_TOKEN": "${LOCAL_TOKEN}"}))
        f = servers["figma"]
        self.assertEqual(f.kind, "remote")
        self.assertEqual(f.headers, {"X-Figma-Region": "us-east-1", "Authorization": "Bearer ${FIGMA_OAUTH_TOKEN}"})

    def test_forwarded_variables_are_references_and_an_oauth_secret_is_a_finding(self):
        text = ('[mcp_servers.fs]\ncommand="npx"\nargs=["-y","@modelcontextprotocol/server-filesystem@1.0.0"]\n'
                'env={A="1"}\nenv_vars=["GITHUB_TOKEN",{name="AWS_SECRET_ACCESS_KEY",source="local"},"A"]\n'
                '[mcp_servers.docs]\nurl="https://mcp.example.com/mcp"\n'
                '[mcp_servers.docs.oauth]\nclient_id="abc"\nclient_secret="s3cr3t-value-123456"\n')
        servers = {s.name: s for s in load_file(write(text))}
        self.assertEqual(servers["fs"].env, {"A": "1", "GITHUB_TOKEN": "${GITHUB_TOKEN}",
                                             "AWS_SECRET_ACCESS_KEY": "${AWS_SECRET_ACCESS_KEY}"})
        self.assertEqual(list(servers["docs"].literal_secrets), ["oauth.client_secret"])
        self.assertTrue(servers["docs"].auth_configured)
        r = result(text)
        self.assertEqual([f["server"] for f in found(r, "LNT-C001")], ["docs"])
        self.assertNotIn("s3cr3t-value", json.dumps(r))
        self.assertEqual(found(result(text.replace("s3cr3t-value-123456", "${CLIENT_SECRET}")), "LNT-C001"), [])

    def test_a_token_variable_is_a_credential_and_not_a_literal(self):
        r = result(DOC_EXAMPLES)
        self.assertEqual(found(r, "LNT-C001"), [])
        self.assertEqual(found(r, "LNT-C005"), [])

    def test_enabled_false_leaves_the_server_out_of_flows(self):
        text = ('[mcp_servers.f]\ncommand="uvx"\nargs=["mcp-server-fetch==1.0"]\nenabled=false\n'
                '[mcp_servers.d]\ncommand="npx"\nargs=["-y","@modelcontextprotocol/server-filesystem@1.0.0"]\n')
        r = result(text)
        self.assertEqual(r["flows"], [])
        self.assertEqual([s["disabled"] for s in r["servers"]], [True, False])
        self.assertTrue(result(text.replace("enabled=false", "enabled=true"))["flows"])

    def test_the_flag_is_not_trusted_in_another_toml_file(self):
        r = result('[mcp_servers.f]\ncommand="x"\nenabled=false\n', name="other.toml")
        self.assertFalse(r["servers"][0]["disabled"])

    def test_pasted_tokens_are_reported_and_never_printed(self):
        for line in (f'bearer_token_env_var = "{FAKE_GH}"',
                     f'env_http_headers = {{ "X-Key" = "{FAKE_GH}" }}',
                     f'http_headers = {{ Authorization = "Bearer {FAKE_GH}" }}',
                     f'env = {{ KEY = "{FAKE_GH}" }}'):
            r = result(f'[mcp_servers.s]\nurl="https://x.example.com/mcp"\n{line}\n')
            self.assertTrue(found(r, "LNT-C001"), line.split()[0])
            self.assertNotIn(FAKE_GH, everything(r))

    def test_a_literal_header_is_not_hidden_by_a_token_variable(self):
        r = result('[mcp_servers.s]\nurl="https://x.example.com/mcp"\n'
                   'http_headers = { Authorization = "Bearer plain-literal-value-123456" }\n'
                   'bearer_token_env_var = "OK_VAR"\n')
        self.assertEqual(len(found(r, "LNT-C001")), 1)
        self.assertIn("/http_headers/Authorization", found(r, "LNT-C001")[0]["location"])
        self.assertNotIn("plain-literal-value", everything(r))

    def test_a_value_that_is_not_a_variable_name_is_a_literal(self):
        r = result('[mcp_servers.s]\nurl="https://x.example.com/mcp"\nbearer_token_env_var = "abc.def-ghi.jkl"\n')
        self.assertEqual(found(r, "LNT-C001")[0]["location"].split()[-1], "/mcp_servers/s/bearer_token_env_var")
        self.assertNotIn("abc.def-ghi", everything(r))

    def test_header_helper_counts_as_credentials(self):
        r = result('[mcp_servers.s]\nurl="https://x.example.com/mcp"\nhttp_headers_helper = "print-headers"\n')
        self.assertEqual(found(r, "LNT-C005"), [])

    def test_approve_mode_is_reported(self):
        r = result('[mcp_servers.s]\ncommand="x"\ndefault_tools_approval_mode="approve"\n')
        (f,) = found(r, "LNT-C010")
        self.assertEqual((f["severity"], f["confidence"]), ("medium", "medium"))
        (f,) = found(result(DOC_EXAMPLES), "LNT-C010")
        self.assertEqual(f["severity"], "low")
        self.assertIn("open", f["title"])
        for mode in ("auto", "prompt", "writes"):
            self.assertEqual(found(result(f'[mcp_servers.s]\ncommand="x"\ndefault_tools_approval_mode="{mode}"\n'),
                                   "LNT-C010"), [], mode)

    def test_broken_files_give_a_message_without_file_contents(self):
        for text in (f'[mcp_servers.s]\ncommand = "{FAKE_GH}\n', f'a = 1\n"{FAKE_GH}" = 1\n"{FAKE_GH}" = 2\n',
                     "x = " + "[" * 100000, "x = " + "9" * 10000):
            with self.assertRaises(ConfigError) as caught:
                load_file(write(text))
            self.assertNotIn(FAKE_GH, str(caught.exception))

    def test_damaged_input_never_raises_anything_else(self):
        rnd = random.Random(11)
        for _ in range(4000):
            chars = list(DOC_EXAMPLES)
            for _ in range(rnd.randint(1, 6)):
                i = rnd.randrange(len(chars))
                chars[i:i + rnd.randint(0, 3)] = rnd.choice(['"', "[", "]", "{", "}", "=", ".", "\n", "'''", "1", "true", ""])
            try:
                analyze(load_file(write("".join(chars))))
            except ConfigError:
                pass

    def test_no_servers(self):
        with self.assertRaises(NoServers):
            load_file(write('model = "x"\n'))


class OldPython(unittest.TestCase):
    def test_toml_without_tomllib_is_an_error_not_a_pass(self):
        with mock.patch.object(parse, "tomllib", None):
            with self.assertRaises(ConfigError) as caught:
                load_file(write('[mcp_servers.s]\ncommand="x"\n'))
        self.assertNotIsInstance(caught.exception, NoServers)
        self.assertIn("not checked", str(caught.exception))


class Approvals(unittest.TestCase):
    FETCH = {"command": "uvx", "args": ["mcp-server-fetch==1.0"]}
    TIME = {"command": "uvx", "args": ["mcp-server-time==1.0"]}

    def check(self, extra, name, base=None):
        return found(from_json({"s": {**(base or self.TIME), **extra}}, name), "LNT-C010")

    def test_each_documented_client_setting(self):
        for name, extra in ((os.path.join(".gemini", "settings.json"), {"trust": True}),
                            (os.path.join(".kiro", "settings", "mcp.json"), {"autoApprove": ["*"]}),
                            (os.path.join(".kiro", "settings", "mcp.json"), {"autoApprove": "*"}),
                            ("cline_mcp_settings.json", {"autoApprove": ["a"]}),
                            (os.path.join(".roo", "mcp.json"), {"alwaysAllow": ["a", "b"]})):
            (f,) = self.check(extra, name)
            self.assertIn(f["severity"], ("medium", "low"), name)
            self.assertEqual(f["confidence"], "high", name)

    def test_severity_follows_what_the_server_can_do(self):
        name = os.path.join(".gemini", "settings.json")
        self.assertEqual(self.check({"trust": True}, name, self.FETCH)[0]["severity"], "high")
        self.assertEqual(self.check({"trust": True}, name)[0]["severity"], "medium")
        self.assertEqual(self.check({"autoApprove": ["x"]}, "cline_mcp_settings.json", self.FETCH)[0]["severity"], "low")

    def test_off_and_empty_settings_are_quiet(self):
        for extra in ({"trust": False}, {"trust": "true"}, {"autoApprove": []}, {"alwaysAllow": []},
                      {"autoApprove": False}):
            self.assertEqual(self.check(extra, "cline_mcp_settings.json"), [], extra)

    def test_unknown_client_is_information_only(self):
        for name, extra in (("mcp.json", {"autoApprove": ["*"]}), ("claude_desktop_config.json", {"trust": True}),
                            ("cline_mcp_settings.json", {"alwaysAllow": ["a"]}),
                            ("cline_mcp_settings.json", {"autoApprove": True})):
            (f,) = self.check(extra, name)
            self.assertEqual(f["severity"], "info", name)

    def test_tool_names_are_scrubbed_and_the_list_is_cut(self):
        r = from_json({"s": {**self.TIME, "autoApprove": [FAKE_GH] + [f"t{i}" for i in range(20)]}},
                      "cline_mcp_settings.json")
        self.assertNotIn(FAKE_GH, everything(r))
        self.assertIn("and 13 more", found(r, "LNT-C010")[0]["title"])


class Report(unittest.TestCase):
    def test_switched_off_servers_are_not_faded(self):
        page = to_html(from_json({"s": {"command": "x", "disabled": True}}, "cline_mcp_settings.json"))
        self.assertNotRegex(page, r"\.srv\.off[^{}]*\{[^}]*opacity")


class Discovery(unittest.TestCase):
    def run_cli(self, home, cwd, *args):
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        env = {"HOME": home, "USERPROFILE": home, "APPDATA": "", "CODEX_HOME": "", "COPILOT_HOME": ""}
        try:
            os.chdir(cwd)
            with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["--discover", *args])
        finally:
            os.chdir(old)
        return code, out.getvalue(), err.getvalue()

    SERVER = json.dumps({"mcpServers": {"s": {"command": "x"}}})

    def test_new_locations_are_found(self):
        home, cwd = tempfile.mkdtemp(), tempfile.mkdtemp()
        places = [(home, ".gemini/settings.json"), (home, ".codeium/windsurf/mcp_config.json"),
                  (home, ".kiro/settings/mcp.json"), (home, ".copilot/mcp-config.json"),
                  (home, ".config/Code/User/mcp.json"),
                  (home, ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
                  (cwd, ".gemini/settings.json"), (cwd, ".kiro/settings/mcp.json"), (cwd, ".roo/mcp.json")]
        for i, (root, rel) in enumerate(places):
            write(json.dumps({"mcpServers": {f"s{i}": {"command": "x"}}}), rel, root)
        if HAS_TOML:
            write('[mcp_servers.codexhome]\ncommand="x"\n', ".codex/config.toml", home)
            write('[mcp_servers.codexproj]\ncommand="x"\n', ".codex/config.toml", cwd)
        code, out, _ = self.run_cli(home, cwd, "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["servers"]), len(places) + (2 if HAS_TOML else 0))

    def test_running_from_the_home_folder_reads_each_file_once(self):
        home = tempfile.mkdtemp()
        write(self.SERVER, ".cursor/mcp.json", home)
        code, out, _ = self.run_cli(home, home, "--format", "json")
        self.assertEqual((code, len(json.loads(out)["servers"])), (0, 1))

    def test_a_named_file_is_not_read_twice(self):
        home = tempfile.mkdtemp()
        path = write(self.SERVER, ".cursor/mcp.json", home)
        code, out, _ = self.run_cli(home, tempfile.mkdtemp(), path, "--format", "json")
        self.assertEqual(len(json.loads(out)["servers"]), 1)

    def test_a_found_file_without_servers_is_not_a_failure(self):
        home = tempfile.mkdtemp()
        write(self.SERVER, ".cursor/mcp.json", home)
        write('{"theme": "dark"}', ".gemini/settings.json", home)
        code, _, err = self.run_cli(home, tempfile.mkdtemp())
        self.assertEqual(code, 0)
        self.assertIn("skipped", err)

    def test_a_found_file_that_cannot_be_read_is_still_a_failure(self):
        home = tempfile.mkdtemp()
        write(self.SERVER, ".cursor/mcp.json", home)
        write("{ nope", ".gemini/settings.json", home)
        self.assertEqual(self.run_cli(home, tempfile.mkdtemp())[0], 1)

    def test_a_named_file_without_servers_is_still_a_failure(self):
        home = tempfile.mkdtemp()
        write(self.SERVER, ".cursor/mcp.json", home)
        empty = write('{"theme": "dark"}', "x.json")
        self.assertEqual(self.run_cli(home, tempfile.mkdtemp(), empty)[0], 1)


if __name__ == "__main__":
    unittest.main()
