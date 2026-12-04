"""Live mode against the stand-in server, and the capability signals."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))
from mcp_lantern import live
from mcp_lantern.analyze import analyze
from mcp_lantern.infer import tool_capabilities
from mcp_lantern.parse import Server

STAND_IN = os.path.join(ROOT, "tests", "stand_in_server.py")
NAMES = ["read_file", "fetch_url", "run_command"]


def local(mode, log=None, **extra):
    args = [STAND_IN, mode] + ([log] if log else [])
    return Server(name=mode, source="x.json", pointer="/mcpServers/x", kind="stdio",
                  command=sys.executable, args=args, **extra)


def remote(url, **extra):
    return Server(name="r", source="x.json", pointer="/mcpServers/r", kind="remote", url=url, **extra)


def read_log(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


class Local(unittest.TestCase):
    def setUp(self):
        self.log = os.path.join(tempfile.mkdtemp(), "log")
        self.wait = live.PROBE_WAIT
        live.PROBE_WAIT = 2.0

    def tearDown(self):
        live.PROBE_WAIT = self.wait

    def names(self, reading):
        return [t["name"] for t in reading["tools"]]

    def test_current_protocol_uses_discovery_and_follows_pages(self):
        got = live.list_tools(local("modern", self.log), timeout=20)
        self.assertEqual((got["protocol"], self.names(got)), ("2026-07-28", NAMES))
        self.assertEqual([m["method"] for m in read_log(self.log)], ["server/discover", "tools/list", "tools/list"])

    def test_older_protocol_falls_back_to_initialize(self):
        got = live.list_tools(local("legacy", self.log), timeout=20)
        self.assertEqual((got["protocol"], self.names(got)), ("2025-11-25", NAMES))
        self.assertEqual([m["method"] for m in read_log(self.log)],
                         ["server/discover", "initialize", "notifications/initialized", "tools/list", "tools/list"])

    def test_old_server_that_exits_on_the_probe_is_started_again(self):
        got = live.list_tools(local("fragile", self.log), timeout=20)
        self.assertEqual(self.names(got), NAMES)
        methods = [m["method"] for m in read_log(self.log)]
        self.assertEqual(methods[:2], ["server/discover", "initialize"])

    def test_old_server_that_ignores_the_probe(self):
        self.assertEqual(self.names(live.list_tools(local("deaf"), timeout=20)), NAMES)

    def test_log_lines_on_stdout_are_skipped(self):
        self.assertEqual(self.names(live.list_tools(local("noisy"), timeout=20)), NAMES)

    def test_requests_from_the_server_are_declined(self):
        live.list_tools(local("asks", self.log), timeout=20)
        replies = [m for m in read_log(self.log) if m.get("id") == "s1"]
        self.assertEqual(replies[0]["error"]["code"], -32601)

    def test_no_tool_is_ever_called(self):
        for mode in ("modern", "legacy"):
            live.list_tools(local(mode, self.log), timeout=20)
        self.assertNotIn("tools/call", [m["method"] for m in read_log(self.log)])

    def test_server_without_tools(self):
        got = live.list_tools(local("notools", self.log), timeout=20)
        self.assertEqual(got["tools"], [])
        self.assertNotIn("tools/list", [m.get("method") for m in read_log(self.log)])

    def test_failures_are_reported(self):
        for mode, words in (("crash", "stopped before answering"), ("loop", "cursor"), ("huge", "more data"),
                            ("future", "-32022")):
            with self.subTest(mode), self.assertRaisesRegex(live.LiveError, words):
                live.list_tools(local(mode), timeout=20)

    def test_silent_server_times_out(self):
        started = time.monotonic()
        with self.assertRaisesRegex(live.LiveError, "timed out"):
            live.list_tools(local("silent"), timeout=4)
        self.assertLess(time.monotonic() - started, 15)

    def test_missing_command(self):
        server = Server(name="m", source="x", pointer="/m", kind="stdio", command="no-such-program-here")
        with self.assertRaisesRegex(live.LiveError, "not found"):
            live.list_tools(server)

    def test_only_absolute_folders_on_the_path_are_searched(self):
        folder = tempfile.mkdtemp()
        name = "lantern-planted.bat" if os.name == "nt" else "lantern-planted"
        planted = os.path.join(folder, name)
        with open(planted, "w", encoding="ascii") as fh:
            fh.write("exit 0\n")
        os.chmod(planted, 0o755)
        here = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, here)
        for path in ("", ".", os.pathsep.join(["", "."])):
            with self.subTest(path), self.assertRaisesRegex(live.LiveError, "not found"):
                live.resolve_program(name, path or os.pathsep)
        with self.assertRaisesRegex(live.LiveError, "relative path"):
            live.resolve_program(os.path.join(".", name), folder)
        self.assertEqual(os.path.normcase(live.resolve_program(name, folder)), os.path.normcase(planted))

    def test_a_current_server_that_dies_later_is_not_started_twice(self):
        with self.assertRaisesRegex(live.LiveError, "stopped before answering"):
            live.list_tools(local("modern-dies", self.log), timeout=20)
        self.assertEqual([m["method"] for m in read_log(self.log)].count("server/discover"), 1)

    def test_long_names_are_handled_quickly(self):
        tool = {"name": "A" * 2_000_000, "inputSchema": {"properties": {"B" * 100_000: {}}}}
        started = time.monotonic()
        tool_capabilities(tool)
        self.assertLess(time.monotonic() - started, 2)

    @unittest.skipIf(os.name == "nt", "checks POSIX process groups")
    def test_child_processes_are_stopped(self):
        live.list_tools(local("child", self.log), timeout=20)
        pid = read_log(self.log)[0]["child"]
        for _ in range(50):
            try:
                with open(f"/proc/{pid}/stat") as fh:
                    if fh.read().rsplit(")", 1)[1].split()[0] == "Z":
                        return
            except FileNotFoundError:
                if os.path.isdir("/proc/self"):
                    return
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return
            time.sleep(0.1)
        self.fail("the grandchild is still running")

    def test_environment_is_limited_to_config_and_allowed_names(self):
        os.environ.update(LANTERN_PRIVATE="hidden-value-1", LANTERN_ALLOWED="passed-value-2")
        self.addCleanup(os.environ.pop, "LANTERN_PRIVATE")
        self.addCleanup(os.environ.pop, "LANTERN_ALLOWED")
        server = local("env", self.log, env={"PLAIN": "literal", "FROM": "${LANTERN_ALLOWED}",
                                             "STOLEN": "${LANTERN_PRIVATE}", "RUN": "$(id)"})
        live.list_tools(server, allowed=("LANTERN_ALLOWED",), timeout=20)
        seen = next(m for m in read_log(self.log) if "env" in m)
        env = seen["env"]
        self.assertEqual((env["PLAIN"], env["FROM"], env["LANTERN_ALLOWED"]),
                         ("literal", "passed-value-2", "passed-value-2"))
        for name in ("LANTERN_PRIVATE", "STOLEN", "RUN"):
            self.assertNotIn(name, env)
        self.assertNotEqual(os.path.realpath(seen["cwd"]), os.path.realpath(os.getcwd()))
        self.assertFalse(os.path.exists(seen["cwd"]))

    def test_reference_in_an_argument_needs_permission(self):
        os.environ["LANTERN_PRIVATE"] = "hidden-value-1"
        self.addCleanup(os.environ.pop, "LANTERN_PRIVATE")
        for argument in ("${LANTERN_PRIVATE}", "$LANTERN_PRIVATE", "{env:LANTERN_PRIVATE}", "%LANTERN_PRIVATE%",
                         "x=${workspaceFolder:-.}", "{file:/etc/hostname}"):
            server = local("legacy")
            server.args.append(argument)
            with self.subTest(argument):
                if argument.startswith("{file:"):
                    self.assertIsNone(live.expand(argument, ())[0])
                with self.assertRaises(live.LiveError) as caught:
                    live.command_line(server, ())
                self.assertNotIn("hidden-value-1", str(caught.exception))


class Remote(unittest.TestCase):
    def start(self, mode):
        self.log = os.path.join(tempfile.mkdtemp(), "log")
        proc = subprocess.Popen([sys.executable, STAND_IN, mode, self.log], stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return f"http://127.0.0.1:{int(proc.stdout.readline())}/mcp"

    def test_both_protocols_with_json_and_event_streams(self):
        for mode, protocol in (("modern-http", "2026-07-28"), ("modern-sse-http", "2026-07-28"),
                               ("legacy-http", "2025-11-25"), ("legacy-sse-http", "2025-11-25")):
            with self.subTest(mode):
                got = live.list_tools(remote(self.start(mode)), timeout=20)
                self.assertEqual((got["protocol"], [t["name"] for t in got["tools"]]), (protocol, NAMES))

    def test_session_is_kept_and_closed(self):
        live.list_tools(remote(self.start("legacy-http")), timeout=20)
        entries = read_log(self.log)
        self.assertEqual(entries[-1]["http"], "DELETE")
        listed = [e for e in entries if e.get("body", {}).get("method") == "tools/list"]
        headers = {k.lower(): v for k, v in listed[0]["headers"].items()}
        self.assertEqual((headers["mcp-session-id"], headers["mcp-protocol-version"]), ("session-1", "2025-11-25"))

    def test_headers_come_from_the_config_and_allowed_variables(self):
        os.environ.update(LANTERN_ALLOWED="passed-value-2", LANTERN_PRIVATE="hidden-value-1")
        self.addCleanup(os.environ.pop, "LANTERN_PRIVATE")
        self.addCleanup(os.environ.pop, "LANTERN_ALLOWED")
        url = self.start("modern-http")
        live.list_tools(remote(url, headers={"Authorization": "Bearer ${LANTERN_ALLOWED}",
                                             "X-Other": "${LANTERN_PRIVATE}"}), ("LANTERN_ALLOWED",), 20)
        headers = {k.lower(): v for k, v in read_log(self.log)[0]["headers"].items()}
        self.assertEqual(headers["authorization"], "Bearer passed-value-2")
        self.assertNotIn("x-other", headers)

    def test_redirects_and_authorization_failures(self):
        for mode, words in (("redirect-http", "redirects are not followed"), ("auth-http", "requires authorization")):
            with self.subTest(mode):
                with self.assertRaisesRegex(live.LiveError, words):
                    live.list_tools(remote(self.start(mode)), timeout=20)
                self.assertEqual(len(read_log(self.log)), 1)

    def test_unsafe_urls_are_never_contacted(self):
        for url in ("http://example.invalid/mcp", "ws://127.0.0.1:1/mcp", "file:///etc/hostname",
                    "https://user:pw@example.invalid/", "https:///nohost", "http://127.0.0.1:99999/"):
            with self.subTest(url), self.assertRaises(live.LiveError):
                live.list_tools(remote(url), timeout=5)


class Signals(unittest.TestCase):
    def caps(self, name, params=(), **hints):
        tool = {"name": name, "inputSchema": {"properties": {p: {} for p in params}}, "annotations": hints}
        return tool_capabilities(tool)

    def test_names_parameters_and_hints(self):
        cases = {
            "read_file": ({"private_data"}, ["path"]),
            "write_file": ({"write"}, ["path", "content"]),
            "list_directory": ({"private_data"}, []),
            "run_command": ({"exec"}, ["command"]),
            "execute_command": ({"exec"}, []),
            "runPythonCode": ({"exec"}, []),
            "fetch": ({"untrusted_input", "egress"}, ["url"]),
            "browser_navigate": ({"untrusted_input", "egress"}, ["url"]),
            "brave_web_search": ({"untrusted_input"}, ["query"]),
            "send_email": ({"egress"}, ["to"]),
            "create_issue": ({"egress", "write"}, ["title"]),
            "list_issues": ({"untrusted_input", "private_data"}, []),
            "read_query": ({"private_data"}, ["query"]),
            "execute_query": ({"private_data"}, ["query"]),     # reads data; not command execution
            "get_current_time": (set(), ["timezone"]),
            "add": (set(), ["a", "b"]),
            "echo": (set(), ["message"]),
            "sequentialthinking": (set(), ["thought"]),
        }
        for name, (expected, params) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.caps(name, params), expected)

    def test_hints(self):
        self.assertEqual(self.caps("thing", destructiveHint=True), {"write"})
        self.assertEqual(self.caps("thing", readOnlyHint=False), {"write"})
        self.assertEqual(self.caps("update_file", readOnlyHint=True), set())
        self.assertEqual(self.caps("thing", openWorldHint=True), {"untrusted_input"})
        self.assertEqual(self.caps("thing"), set())

    def test_odd_tool_definitions_do_not_fail(self):
        for tool in ({"name": ""}, {"name": "x", "inputSchema": []}, {"name": "x", "annotations": "yes"},
                     {"name": "x", "inputSchema": {"properties": None}}):
            self.assertEqual(tool_capabilities(tool), set())


class Merging(unittest.TestCase):
    def server(self, name, package=None):
        return Server(name=name, source="x.json", pointer=f"/mcpServers/{name}", kind="stdio",
                      command="npx", args=[package] if package else [])

    def reading(self, *names):
        return {"protocol": "2026-07-28", "tools": [{"name": n} for n in names]}

    def test_live_adds_to_the_catalog_and_never_removes(self):
        server = self.server("files", "@modelcontextprotocol/server-filesystem")
        got = analyze([server], live={"files": self.reading("run_command")})
        row = got["servers"][0]
        self.assertEqual((row["basis"], row["caps"]), ("live", ["private_data", "exec", "write"]))
        self.assertIn("Kept from the catalog", row["note"])
        self.assertIn("files", got["scope"])

    def test_unknown_server_with_quiet_tools(self):
        got = analyze([self.server("odd")], live={"odd": self.reading("ponder")})
        row = got["servers"][0]
        self.assertEqual((row["basis"], row["confidence"], row["caps"]), ("live", "low", []))
        self.assertNotIn("LNT-C008", [f["rule"] for f in got["findings"]])

    def test_annotation_stays_and_the_difference_is_reported(self):
        got = analyze([self.server("mine")], {"mine": {"caps": ["write"], "note": "n"}},
                      live={"mine": self.reading("run_command", "delete_file")})
        self.assertEqual((got["servers"][0]["basis"], got["servers"][0]["caps"]), ("annotation", ["write"]))
        finding = next(f for f in got["findings"] if f["rule"] == "LNT-C012")
        self.assertIn("exec", finding["detail"])

    def test_failure_keeps_the_static_answer(self):
        got = analyze([self.server("odd")], live={"odd": {"error": "odd: no answer"}})
        self.assertEqual(got["servers"][0]["basis"], "unknown")
        self.assertEqual({"LNT-C008", "LNT-C011"} - {f["rule"] for f in got["findings"]}, set())

    def test_tool_names_are_scrubbed(self):
        token = "ghp_" + "a" * 36
        got = analyze([self.server("odd")], live={"odd": self.reading("read-" + token, "x")})
        self.assertNotIn(token, json.dumps(got))


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "log")
        self.config = self.write("mcp.json", {"good": {"command": sys.executable, "args": [STAND_IN, "modern", self.log]},
                                              "bad": {"command": sys.executable, "args": [STAND_IN, "crash"],
                                                      "env": {"STAND_IN_TOKEN": "plain-secret-value"}}})

    def write(self, name, servers):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"mcpServers": servers}, fh)
        return path

    def run_tool(self, *args, stdin=""):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        return subprocess.run([sys.executable, "-m", "mcp_lantern", *args], input=stdin, capture_output=True,
                              text=True, encoding="utf-8", env=env, timeout=60)

    def test_nothing_starts_without_agreement(self):
        got = self.run_tool(self.config, "--live", "good", stdin="y\n")
        self.assertEqual(got.returncode, 2, got.stderr)
        self.assertIn("Nothing was started", got.stderr)
        self.assertIn("stand_in_server.py", got.stderr)
        self.assertFalse(os.path.exists(self.log))

    def test_nothing_starts_without_being_named(self):
        got = self.run_tool(self.config)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertFalse(os.path.exists(self.log))
        self.assertIn("No server was started", got.stdout)

    def test_named_server_is_read(self):
        got = self.run_tool(self.config, "--live", "good", "--yes", "--format", "json")
        self.assertEqual(got.returncode, 0, got.stderr)
        rows = {r["name"]: r for r in json.loads(got.stdout)["servers"]}
        self.assertEqual(rows["good"]["basis"], "live")
        self.assertEqual([t["name"] for t in rows["good"]["tools"]], NAMES)
        self.assertNotIn("tools", rows["bad"])

    def test_failure_is_reported_without_the_secret(self):
        got = self.run_tool(self.config, "--live", "bad", "--yes", "--format", "json")
        self.assertEqual(got.returncode, 1, got.stderr)
        self.assertIn("LNT-C011", got.stdout)
        self.assertNotIn("plain-secret-value", got.stdout + got.stderr)

    def test_bad_requests(self):
        for args in (["--live", "nobody"], ["--yes"], ["--pass-env", "X"], ["--live", "good", "--baseline", self.config],
                     ["--live", "good", "--live-timeout", "0"], ["--per-client", "--baseline", self.config],
                     ["--per-client", "--combined"], ["--live", "good", "--format", "html"]):
            with self.subTest(args):
                self.assertEqual(self.run_tool(self.config, *args).returncode, 2)
        self.assertFalse(os.path.exists(self.log))

    def test_same_name_in_two_files_needs_the_full_id(self):
        second = self.write(os.path.join("more", "other.json"), {"good": {"command": "x"}})
        got = self.run_tool(self.config, second, "--live", "good", "--yes")
        self.assertEqual(got.returncode, 2)
        self.assertIn("mcp.json:good", got.stderr)
        self.assertEqual(self.run_tool(self.config, second, "--live", "mcp.json:good", "--yes").returncode, 0)

    def test_per_client_keeps_flows_inside_one_client(self):
        reader = self.write(os.path.join(".cursor", "mcp.json"),
                            {"fs": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem", "/srv/x"]}})
        fetcher = self.write("claude_desktop_config.json", {"web": {"command": "uvx", "args": ["mcp-server-fetch"]}})
        together = json.loads(self.run_tool(reader, fetcher, "--format", "json").stdout)
        self.assertIn("LNT-F001", [f["rule"] for f in together["flows"]])
        self.assertNotIn("clients", together)
        apart = json.loads(self.run_tool(reader, fetcher, "--per-client", "--format", "json").stdout)
        self.assertEqual(apart["flows"], [])
        self.assertEqual([c["name"] for c in apart["clients"]], ["Cursor", "Claude Desktop"])
        text = self.run_tool(fetcher, self.write(".mcp.json", {"all": {"command": "npx", "args": ["server-github"]}}),
                             "--per-client").stdout
        self.assertIn(" Claude Code\n", text)
        self.assertIn("disable all", text)


if __name__ == "__main__":
    unittest.main()
