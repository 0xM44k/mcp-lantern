"""Regression tests for faults found by review in 0.2.1."""
import json, os, random, sys, tempfile, time, unittest
from itertools import combinations

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from mcp_lantern import diff as diffmod
from mcp_lantern.analyze import analyze, load_annotations
from mcp_lantern.flows import compute_flows, smallest_fix
from mcp_lantern.parse import load_file
from mcp_lantern.render import to_text

FAKE_GH = "ghp_" + "a1B2" * 9


def report(servers, name="mcp.json", folder=None):
    folder = folder or tempfile.mkdtemp()
    path = os.path.join(folder, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        json.dump({"mcpServers": servers}, fh)
    return analyze(load_file(path))


def rules(result):
    return [f["rule"] for f in result["findings"]]


def one(spec, **kw):
    return report({"s": spec}, **kw)


class Disabled(unittest.TestCase):
    S = {"f": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-fetch@1.0.0"], "disabled": True},
         "d": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"], "disabled": True}}

    def test_clients_that_honour_the_flag_leave_the_server_out_of_flows(self):
        for name in ("cline_mcp_settings.json", "mcp_settings.json", os.path.join(".roo", "mcp.json"),
                     os.path.join(".kiro", "settings", "mcp.json")):
            r = report(self.S, name=name)
            self.assertEqual(r["flows"], [], name)
            self.assertTrue(all(s["disabled"] for s in r["servers"]), name)

    def test_other_clients_still_count_it_and_say_so(self):
        r = report(self.S, name="claude_desktop_config.json")
        self.assertTrue(r["flows"])
        self.assertEqual(rules(r).count("LNT-C009"), 2)

    def test_secrets_in_a_disabled_server_are_still_reported(self):
        r = report({"x": {"command": "x", "env": {"K": FAKE_GH}, "disabled": True}}, name="cline_mcp_settings.json")
        self.assertIn("LNT-C001", rules(r))


class Launch(unittest.TestCase):
    def test_combined_shell_flags(self):
        for cmd, args in (("bash", ["-lc", "npx -y some-server"]), ("/bin/sh", ["-ec", "x"]),
                          ("pwsh.exe", ["-EncodedCommand", "AAAA"]), ("powershell", ["-Com", "x"])):
            self.assertIn("LNT-C003", rules(one({"command": cmd, "args": args})), cmd)
        self.assertNotIn("LNT-C003", rules(one({"command": "bash", "args": ["--norc", "server.sh"]})))

    def test_podman_is_checked_like_docker(self):
        r = one({"command": "podman", "args": ["run", "--privileged", "-v", "/:/host", "img:1.0"]})
        self.assertEqual(rules(r).count("LNT-C006"), 2)

    def test_container_run_and_compose_do_not_invent_an_image(self):
        for args in (["container", "run", "-i", "mcp/fetch:1.2.0"], ["compose", "run", "svc"], ["compose", "up"]):
            self.assertNotIn("LNT-C002", rules(one({"command": "docker", "args": args})), args)
        self.assertIn("LNT-C002", rules(one({"command": "docker", "args": ["container", "run", "mcp/fetch"]})))

    def test_capabilities_and_host_pid(self):
        r = one({"command": "docker", "args": ["run", "--cap-add=SYS_ADMIN", "--pid", "host", "img:1"]})
        self.assertEqual(rules(r).count("LNT-C006"), 2)
        inner = one({"command": "docker", "args": ["run", "img:1", "--privileged"]})
        self.assertNotIn("LNT-C006", rules(inner))     # that flag belongs to the program in the container


class Remote(unittest.TestCase):
    def test_unencrypted_websocket(self):
        self.assertIn("LNT-C004", rules(one({"url": "ws://remote.example:9000/mcp"})))
        self.assertNotIn("LNT-C004", rules(one({"url": "ws://localhost:9000/mcp"})))

    def test_mcp_remote_bridge_to_plain_http(self):
        r = one({"command": "npx", "args": ["-y", "mcp-remote@0.1.1", "http://remote.example/sse", "--allow-http"]})
        self.assertIn("LNT-C004", rules(r))

    def test_references_after_any_scheme_are_not_literals(self):
        for value in ("bearer ${MY_TOKEN}", "token ${MY_TOKEN}", "Basic ${B}"):
            r = one({"url": "https://x.example/mcp", "headers": {"Authorization": value}})
            self.assertNotIn("LNT-C001", rules(r), value)

    def test_gemini_http_url(self):
        r = one({"httpUrl": "https://x.example/mcp"})
        self.assertEqual(r["servers"][0]["kind"], "remote")

    def test_secret_in_url_points_at_the_url(self):
        r = one({"url": "https://x.example/mcp/" + FAKE_GH})
        self.assertTrue(any(f["location"].endswith("/url") for f in r["findings"] if f["rule"] == "LNT-C001"))


class Secrets(unittest.TestCase):
    def test_more_token_formats_are_hidden(self):
        body = "A1b2C3d4" * 5
        for token in ("ASIA" + "ABCD1234" * 2, "glpat-" + body[:20], "hf_" + body[:34],
                      "npm_" + body[:36], "sk_live_" + body[:24]):
            r = one({"command": "x", "args": [token]})
            self.assertNotIn(token, json.dumps(r), token[:6])
            self.assertIn("LNT-C001", rules(r), token[:6])


class Robustness(unittest.TestCase):
    def test_bad_annotation_values_are_an_error_not_a_crash(self):
        path = os.path.join(tempfile.mkdtemp(), "a.json")
        with open(path, "w") as fh:
            json.dump({"x": {"caps": [{}]}}, fh)
        with self.assertRaises(ValueError):
            load_annotations(path)

    def test_terminal_control_characters_are_made_visible(self):
        r = report({"evil\u001b[2J\u202e": {"command": "x\u0007"}})
        text = to_text(r) + diffmod.to_text(diffmod.compute_diff(report({}  or {"a": {"command": "y"}}), r))
        self.assertFalse([c for c in text if c in "\u001b\u0007\u202e"])
        self.assertIn("\\x1b", text)

    def test_smallest_fix_matches_exhaustive_search(self):
        rnd = random.Random(3)
        caps = ["untrusted_input", "private_data", "egress", "exec", "write"]
        for _ in range(200):
            servers = [{"id": f"s{i}", "caps": rnd.sample(caps, rnd.randint(0, 3))} for i in range(rnd.randint(1, 8))]
            ids = sorted(s["id"] for s in servers)
            def clear(gone):
                return not [f for f in compute_flows(servers, set(ids) - set(gone)) if f["severity"] == "high"]
            want = next(list(c) for k in range(len(ids) + 1) for c in combinations(ids, k) if clear(c))
            self.assertEqual(smallest_fix(servers), (want, True))

    def test_smallest_fix_is_quick_for_many_servers(self):
        servers = [{"id": f"s{i:02d}", "caps": ["untrusted_input", "exec", "private_data", "egress"]} for i in range(40)]
        start = time.time()
        ids, exact = smallest_fix(servers)
        self.assertTrue(exact)
        self.assertEqual(len(ids), 40)
        self.assertLess(time.time() - start, 1)


if __name__ == "__main__":
    unittest.main()
