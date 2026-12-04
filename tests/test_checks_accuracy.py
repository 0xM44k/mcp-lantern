"""Cases where 0.2.0 reported the wrong thing or crashed."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from mcp_lantern import diff as diffmod
from mcp_lantern.analyze import analyze
from mcp_lantern.parse import load_file


def findings(command, args, rule, name="s"):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "mcp.json")
    with open(p, "w") as fh:
        json.dump({"mcpServers": {name: {"command": command, "args": args}}}, fh)
    return [f["title"] for f in analyze(load_file(p))["findings"] if f["rule"] == rule]


class Pinning(unittest.TestCase):
    def check(self, cases):
        for command, args, flagged in cases:
            with self.subTest(command=command, args=args):
                got = findings(command, args, "LNT-C002")
                self.assertEqual(bool(got), flagged, got)

    def test_runner_options_that_take_a_value(self):
        self.check([
            ("uvx", ["--python", "3.12", "tool==1.0.0"], False),
            ("uvx", ["--with", "extra==1.0", "tool==1.0.0"], False),
            ("uvx", ["--from", "pkg==1.0.0", "tool"], False),
            ("uvx", ["--from", "pkg", "tool"], True),
            ("npx", ["-y", "--registry", "https://r.example", "pkg@1.2.3"], False),
            ("npx", ["-p", "pkg@1.2.3", "bin"], False),
            ("npx", ["--package=pkg", "bin"], True),
        ])

    def test_uv_tool_run(self):
        self.check([("uv", ["tool", "run", "tool==1.0.0"], False), ("uv", ["tool", "run", "tool"], True)])
        self.assertIn("tool is not pinned", findings("uv", ["tool", "run", "tool"], "LNT-C002")[0])

    def test_ranges_and_tags_are_not_pins(self):
        self.check([
            ("npx", ["pkg@^1.2.3"], True), ("npx", ["pkg@~1.2.3"], True), ("npx", ["pkg@1"], True),
            ("npx", ["pkg@next"], True), ("npx", ["pkg@1.2.3-rc.1"], False), ("npx", ["@s/pkg@2.0.0"], False),
            ("uvx", ["pkg@1.2.3"], False), ("uvx", ["pkg>=1.0"], True), ("uvx", ["pkg==1.*"], True),
            ("uvx", ["pkg[extra]==1.0.0"], False),
        ])

    def test_urls_and_local_paths(self):
        self.check([
            ("uvx", ["git+https://user:x@github.com/o/r"], True),
            ("uvx", ["git+https://github.com/o/r@v1.2.0"], False),
            ("uvx", ["git+https://github.com/o/r@" + "a" * 40], False),
            ("uvx", ["git+https://github.com/o/r@main"], True),
            ("npx", ["./local-server"], False),
            ("npx", ["/opt/server"], False),
        ])

    def test_windows_cmd_wrapper(self):
        self.check([("cmd", ["/c", "npx", "-y", "pkg"], True), ("cmd", ["/c", "npx", "-y", "pkg@1.0.0"], False)])
        self.assertEqual(findings("cmd", ["/c", "npx", "-y", "pkg@1.0.0"], "LNT-C003"), [])
        self.assertTrue(findings("cmd", ["/c", "del x & start y"], "LNT-C003"))


class Docker(unittest.TestCase):
    def test_option_values_are_not_the_image(self):
        for opts in (["--platform", "linux/amd64"], ["--memory", "1g"], ["--add-host", "a:1.2.3.4"],
                     ["--env-file", "x.env"], ["--security-opt", "no-new-privileges"], ["-l", "a=b"]):
            with self.subTest(opts):
                self.assertEqual(findings("docker", ["run", "-i", *opts, "img:1.0"], "LNT-C002"), [])
                self.assertTrue(findings("docker", ["run", "-i", *opts, "img"], "LNT-C002"))

    def test_docker_exe_is_checked(self):
        for cmd in ("docker.exe", "C:\\Program Files\\Docker\\docker.exe"):
            with self.subTest(cmd):
                self.assertTrue(findings(cmd, ["run", "--privileged", "img:1.0"], "LNT-C006"))

    def test_other_spellings_of_risky_options(self):
        for opts in (["--privileged=true"], ["--mount", "type=bind,source=/,target=/host"],
                     ["--mount=type=bind,src=/,dst=/host"]):
            with self.subTest(opts):
                self.assertTrue(findings("docker", ["run", *opts, "img:1.0"], "LNT-C006"))
        self.assertEqual(findings("docker", ["run", "--privileged=false", "--mount",
                                             "type=bind,source=/srv/x,target=/x", "img:1.0"], "LNT-C006"), [])


class Paths(unittest.TestCase):
    FS = "@modelcontextprotocol/server-filesystem@1.0.0"

    def test_home_directories_are_broad(self):
        for path in ("/home/alice", "/Users/alice/", "C:\\Users\\alice", "C:/", "${HOME}", "/etc"):
            with self.subTest(path):
                self.assertTrue(findings("npx", ["-y", self.FS, path], "LNT-C007", "files"))

    def test_project_directories_are_not(self):
        for path in ("/home/alice/project", "C:\\Users\\alice\\code\\app", "/srv/docs"):
            with self.subTest(path):
                self.assertEqual(findings("npx", ["-y", self.FS, path], "LNT-C007", "files"), [])


class Errors(unittest.TestCase):
    def run_cli(self, *a):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        return subprocess.run([sys.executable, "-m", "mcp_lantern", *a], capture_output=True, text=True, env=env)

    def assertClean(self, result):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_unreadable_inputs_and_outputs(self):
        d = tempfile.mkdtemp()
        binary, deep = os.path.join(d, "b.json"), os.path.join(d, "deep.json")
        with open(binary, "wb") as fh:
            fh.write(b"\xff\xfe\x00{")
        with open(deep, "w") as fh:
            fh.write('{"a":' * 100000 + "1" + "}" * 100000)
        good = os.path.join(ROOT, "examples", "risky.mcp.json")
        self.assertClean(self.run_cli(d))
        self.assertClean(self.run_cli(binary))
        self.assertClean(self.run_cli(deep))
        self.assertClean(self.run_cli(good, "--annotate", deep))
        self.assertClean(self.run_cli(good, "--annotate", binary))
        self.assertClean(self.run_cli(good, "-o", os.path.join(d, "no", "such", "dir")))


class Baseline(unittest.TestCase):
    def diff(self, old, new):
        results = []
        for spec in (old, new):
            p = os.path.join(tempfile.mkdtemp(), "mcp.json")
            with open(p, "w") as fh:
                json.dump({"mcpServers": {"s": spec}}, fh)
            results.append(analyze(load_file(p)))
        return diffmod.compute_diff(*results)

    def test_second_problem_under_the_same_rule_is_new(self):
        old = {"command": "docker", "args": ["run", "--network=host", "img:1.0"]}
        new = {"command": "docker", "args": ["run", "--network=host", "--privileged", "img:1.0"]}
        d = self.diff(old, new)
        self.assertEqual([f["title"] for f in d["findings_introduced"]], ["Container runs with --privileged"])
        self.assertEqual(diffmod.worst_new_severity(d), "high")
        self.assertEqual(d["findings_resolved"], [])

    def test_second_credential_argument_is_new(self):
        old = {"command": "node", "args": ["s.js", "--token", "abc123def"]}
        new = {"command": "node", "args": ["s.js", "--token", "abc123def", "--password", "ghi456jkl"]}
        self.assertEqual([f["rule"] for f in self.diff(old, new)["findings_introduced"]], ["LNT-C001"])

    def test_moved_finding_is_not_new(self):
        old = {"command": "docker", "args": ["run", "--privileged", "img:1.0"]}
        new = {"command": "docker", "args": ["run", "-i", "--privileged", "img:1.0"]}
        self.assertEqual(self.diff(old, new)["findings_introduced"], [])


if __name__ == "__main__":
    unittest.main()
