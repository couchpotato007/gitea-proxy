import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gitea_proxy import Policy, Upstream, load_config, parse_push_refs, serve  # noqa: E402

ZERO = "0" * 40
SHA = "1" * 40


def pkt(line):
    data = line.encode()
    return f"{len(data) + 4:04x}".encode() + data


def push_body(*refs):
    lines = [pkt(f"{ZERO} {SHA} {refs[0]}\0report-status side-band-64k")]
    lines += [pkt(f"{ZERO} {SHA} {r}") for r in refs[1:]]
    return b"".join(lines) + b"0000PACK..."


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(["Owner/One", "owner/two"], "claude/")

    def allowed(self, method, path, body=b"", encoding=None):
        kind, _ = self.policy.decide(method, path, encoding, body)
        return kind is not None

    def test_reads_every_configured_repo_but_no_other(self):
        self.assertTrue(self.allowed("GET", "/api/v1/repos/owner/one/issues?state=open"))
        self.assertTrue(self.allowed("GET", "/api/v1/repos/owner/two/pulls/3"))
        self.assertFalse(self.allowed("GET", "/api/v1/repos/owner/three/issues"))
        self.assertFalse(self.allowed("GET", "/api/v1/repos/owner/one-more/issues"))

    def test_secrets_hooks_and_keys_stay_hidden(self):
        for sub in ("hooks", "keys", "actions/secrets", "actions/variables/x"):
            self.assertFalse(self.allowed("GET", f"/api/v1/repos/owner/one/{sub}"), sub)

    def test_issue_and_pr_work_is_allowed(self):
        self.assertTrue(self.allowed("POST", "/api/v1/repos/owner/one/issues"))
        self.assertTrue(self.allowed("POST", "/api/v1/repos/owner/two/issues/5/comments"))
        self.assertTrue(self.allowed("PATCH", "/api/v1/repos/owner/one/pulls/5"))
        self.assertTrue(self.allowed("DELETE", "/api/v1/repos/owner/one/issues/5/labels/2"))

    def test_merge_contents_settings_and_deletes_are_denied(self):
        self.assertFalse(self.allowed("POST", "/api/v1/repos/owner/one/pulls/5/merge"))
        self.assertFalse(self.allowed("PUT", "/api/v1/repos/owner/one/contents/a.txt"))
        self.assertFalse(self.allowed("PATCH", "/api/v1/repos/owner/one"))
        self.assertFalse(self.allowed("DELETE", "/api/v1/repos/owner/one/issues/5"))
        self.assertFalse(self.allowed("POST", "/api/v1/user/repos"))

    def test_suspicious_paths_are_denied(self):
        self.assertFalse(self.allowed("GET", "/api/v1/repos/owner/one/../three"))
        self.assertFalse(self.allowed("GET", "/api/v1/repos/owner%2Fthree"))
        self.assertFalse(self.allowed("GET", "/api/v1/repos/owner/one//x"))

    def test_fetch_is_allowed_for_configured_repos(self):
        self.assertTrue(
            self.allowed("GET", "/owner/one.git/info/refs?service=git-upload-pack")
        )
        self.assertTrue(self.allowed("POST", "/owner/two/git-upload-pack"))
        self.assertFalse(self.allowed("POST", "/owner/three.git/git-upload-pack"))
        self.assertFalse(self.allowed("GET", "/owner/one.git/info/refs?service=x"))

    def test_push_only_to_prefix(self):
        path = "/owner/one.git/git-receive-pack"
        self.assertTrue(self.allowed("POST", path, push_body("refs/heads/claude/x")))
        self.assertFalse(self.allowed("POST", path, push_body("refs/heads/main")))
        self.assertFalse(self.allowed("POST", path, push_body("refs/heads/claude/")))
        self.assertFalse(
            self.allowed("POST", path, push_body("refs/heads/claude/x", "refs/tags/v1"))
        )
        self.assertFalse(
            self.allowed("POST", path, push_body("refs/heads/claude/x"), encoding="gzip")
        )

    def test_unparseable_push_is_denied(self):
        self.assertIsNone(parse_push_refs(b"zzzz"))
        self.assertIsNone(parse_push_refs(b"00ff" + b"short"))
        self.assertIsNone(parse_push_refs(pkt("push-cert\0") + b"0000"))

    def test_empty_config_is_rejected(self):
        with self.assertRaises(ValueError):
            Policy([], "claude/")
        with self.assertRaises(ValueError):
            Policy(["a/b"], "")


class FakeGitea(BaseHTTPRequestHandler):
    """Echoes method, path and Authorization back as JSON."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        data = json.dumps(
            {
                "server": self.server.label,
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "cookie": self.headers.get("Cookie"),
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "session=secret")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = handle_any


def start_fake(label):
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitea)
    server.label = label
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fakes = [start_fake("a"), start_fake("b")]
        upstreams = [
            Upstream(
                name=label,
                url=urlsplit(f"http://127.0.0.1:{fake.server_address[1]}"),
                port=0,
                token=f"token-{label}",
                repos=(repo,),
                push_prefix="claude/",
            )
            for label, fake, repo in [
                ("a", cls.fakes[0], "owner/one"),
                ("b", cls.fakes[1], "other/two"),
            ]
        ]
        cls.servers = serve("127.0.0.1", upstreams)
        cls.ports = [s.server_address[1] for s in cls.servers]

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers + cls.fakes:
            s.shutdown()
            s.server_close()

    def request(self, upstream, method, path, body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.ports[upstream]}{path}",
            method=method,
            data=body,
            headers={"Authorization": "token from-the-jail", "Cookie": "c=1"},
        )
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers, e.read()

    def test_api_request_goes_to_its_upstream_with_the_real_token(self):
        status, headers, body = self.request(0, "GET", "/api/v1/repos/owner/one/issues")
        self.assertEqual(status, 200)
        seen = json.loads(body)
        self.assertEqual(seen["server"], "a")
        self.assertEqual(seen["authorization"], "token token-a")
        self.assertIsNone(seen["cookie"])
        self.assertIsNone(headers.get("Set-Cookie"))

        status, _, body = self.request(1, "GET", "/api/v1/repos/other/two/issues")
        self.assertEqual(json.loads(body)["authorization"], "token token-b")

    def test_each_upstream_only_knows_its_own_repos(self):
        status, _, body = self.request(0, "GET", "/api/v1/repos/other/two/issues")
        self.assertEqual(status, 403)
        self.assertIn(b"gitea-proxy: denied", body)

    def test_git_uses_basic_auth(self):
        body = push_body("refs/heads/claude/feature")
        status, _, data = self.request(1, "POST", "/other/two.git/git-receive-pack", body)
        self.assertEqual(status, 200)
        auth = json.loads(data)["authorization"]
        self.assertEqual(auth, "Basic " + base64.b64encode(b"agent:token-b").decode())

    def test_push_to_main_never_reaches_upstream(self):
        body = push_body("refs/heads/main")
        status, _, data = self.request(1, "POST", "/other/two.git/git-receive-pack", body)
        self.assertEqual(status, 403)
        self.assertIn(b"push only to refs/heads/claude/*", data)


class LoadConfigTest(unittest.TestCase):
    def write(self, directory, name, content):
        path = os.path.join(directory, name)
        with open(path, "w") as f:
            f.write(content)
        return path

    def config(self, directory, upstreams):
        return self.write(directory, "c.json", json.dumps({"upstreams": upstreams}))

    def test_reads_token_and_defaults(self):
        with tempfile.TemporaryDirectory() as d:
            token = self.write(d, "t", "secret\n")
            listen, [u] = load_config(
                self.config(
                    d,
                    [{"name": "x", "url": "https://h:3000/", "port": 1, "tokenFile": token, "repos": ["a/b"]}],
                )
            )
        self.assertEqual(listen, "127.0.0.1")
        self.assertEqual(u.token, "secret")
        self.assertEqual(u.push_prefix, "claude/")
        self.assertEqual(u.url.port, 3000)

    def test_rejects_duplicate_ports_and_empty_tokens(self):
        with tempfile.TemporaryDirectory() as d:
            token = self.write(d, "t", "secret")
            empty = self.write(d, "e", "\n")
            u = {"name": "x", "url": "https://h", "port": 1, "tokenFile": token, "repos": ["a/b"]}
            with self.assertRaisesRegex(ValueError, "used twice"):
                load_config(self.config(d, [u, {**u, "name": "y"}]))
            with self.assertRaisesRegex(ValueError, "empty"):
                load_config(self.config(d, [{**u, "tokenFile": empty}]))
            with self.assertRaisesRegex(ValueError, "sub-path"):
                load_config(self.config(d, [{**u, "url": "https://h/gitea"}]))


if __name__ == "__main__":
    unittest.main()
