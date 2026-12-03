"""Gitea filter proxy for a jailed agent.

Runs OUTSIDE the jail, holds the real tokens and forwards only an allowlist of
requests. One listener per upstream Gitea server, each restricted to its own
list of repos. The agent talks to http://127.0.0.1:<port> with a dummy token;
whatever Authorization it sends is dropped.

Allowed per upstream, for its repos only:
  - reading the repo through the API (except hooks, deploy keys, secrets)
  - issues, comments, labels, milestones, pull requests (create/edit/review)
  - git fetch over HTTP
  - git push over HTTP, but only to refs/heads/<pushPrefix>*
Everything else is 403, in particular: merging PRs, the contents/branches/tags
API (direct commits), repo settings, deleting issues, other repos.

Usage: gitea_proxy.py --config config.json

    {
      "listen": "127.0.0.1",
      "upstreams": [
        {
          "name": "tnt",
          "url": "https://gitea.example.org:3000",
          "port": 3080,
          "tokenFile": "~/.config/gitea-proxy/tnt.token",
          "repos": ["owner/repo"],
          "pushPrefix": "claude/"
        }
      ]
    }
"""

import argparse
import base64
import http.client
import json
import os
import re
import ssl
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import SplitResult, parse_qs, urlsplit

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
    "host",
    "authorization",
    "content-length",
    "cookie",
}


@dataclass(frozen=True)
class Upstream:
    name: str
    url: SplitResult
    port: int
    token: str
    repos: tuple[str, ...]
    push_prefix: str


class Policy:
    """Which requests may pass for one upstream. Pure, no I/O."""

    def __init__(self, repos, push_prefix):
        if not repos:
            raise ValueError("at least one repo is required")
        if not push_prefix:
            raise ValueError("pushPrefix must not be empty")
        alternatives = "|".join(re.escape(r.lower()) for r in repos)
        R = r"/api/v1/repos/(?:" + alternatives + r")"
        N = r"/\d+"
        rules = {
            "GET": [
                r"/api/v1/version",
                r"/api/v1/user",
                r"/api/v1/users/[^/]+",
                r"/api/v1/settings/[a-z_]+",
                R + r"(?!/(hooks|keys|actions/(secrets|variables))(/|$))(/.*)?",
            ],
            "POST": [
                R + r"/issues",
                R + r"/issues" + N + r"/(comments|labels|reactions|dependencies|blocks)",
                R + r"/issues" + N + r"/assets",
                R + r"/issues/comments" + N + r"/assets",
                R + r"/issues/comments" + N + r"/reactions",
                R + r"/labels",
                R + r"/milestones",
                R + r"/pulls",
                R + r"/pulls" + N + r"/(reviews|requested_reviewers)",
                R + r"/pulls" + N + r"/reviews" + N + r"/comments",
            ],
            "PATCH": [
                R + r"/issues" + N,
                R + r"/issues/comments" + N,
                R + r"/labels" + N,
                R + r"/milestones" + N,
                R + r"/pulls" + N,
            ],
            "PUT": [
                R + r"/issues" + N + r"/labels",
            ],
            "DELETE": [
                R + r"/issues" + N + r"/labels(" + N + r")?",
                R + r"/issues" + N + r"/reactions",
                R + r"/issues" + N + r"/(dependencies|blocks)",
                R + r"/issues/comments" + N + r"(/reactions)?",
            ],
        }
        self.api_rules = {m: [re.compile(p) for p in ps] for m, ps in rules.items()}
        git = r"/(?:" + alternatives + r")(?:\.git)?"
        self.git_info_refs = re.compile(git + r"/info/refs")
        self.git_upload = re.compile(git + r"/git-upload-pack")
        self.git_receive = re.compile(git + r"/git-receive-pack")
        self.push_prefix = "refs/heads/" + push_prefix

    def decide(self, method, raw_path, content_encoding, body):
        """Return (kind, None) if allowed, kind being "api" or "git", else (None, reason)."""
        url = urlsplit(raw_path)
        path = url.path.lower()
        if ".." in path or "//" in path or "%" in path:
            return None, "suspicious path"

        if path.startswith("/api/"):
            if any(r.fullmatch(path) for r in self.api_rules.get(method, [])):
                return "api", None
            return None, "API endpoint not allowlisted"

        if method == "GET" and self.git_info_refs.fullmatch(path):
            service = parse_qs(url.query).get("service", [""])[0]
            if service not in ("git-upload-pack", "git-receive-pack"):
                return None, "unknown git service"
            return "git", None
        if method == "POST" and self.git_upload.fullmatch(path):
            return "git", None
        if method == "POST" and self.git_receive.fullmatch(path):
            if content_encoding:
                return None, "compressed push not supported"
            refs = parse_push_refs(body)
            if refs is None:
                return None, "could not parse push commands"
            bad = [
                r
                for r in refs
                if not (r.startswith(self.push_prefix) and len(r) > len(self.push_prefix))
            ]
            if bad:
                return None, f"push only to {self.push_prefix}*, not {', '.join(bad)}"
            return "git", None
        return None, "not an allowed git or API path"


def parse_push_refs(body):
    """Refs updated by a receive-pack request; None if it can't be parsed safely."""
    refs, pos = [], 0
    try:
        while True:
            if pos + 4 > len(body):
                return None
            length = int(body[pos : pos + 4], 16)
            if length == 0:
                return refs
            if length < 4 or pos + length > len(body):
                return None
            line = body[pos + 4 : pos + length].split(b"\0", 1)[0].rstrip(b"\n").decode()
            pos += length
            if line.startswith("shallow "):
                continue
            parts = line.split(" ")
            if len(parts) != 3:  # push-cert or something unexpected
                return None
            refs.append(parts[2])
    except (ValueError, UnicodeDecodeError):
        return None


def read_body(handler):
    if handler.headers.get("Transfer-Encoding", "").lower() == "chunked":
        chunks = []
        while True:
            size = int(handler.rfile.readline().split(b";")[0].strip(), 16)
            if size == 0:
                handler.rfile.readline()
                return b"".join(chunks)
            chunks.append(handler.rfile.read(size))
            handler.rfile.readline()
    return handler.rfile.read(int(handler.headers.get("Content-Length") or 0))


def make_handler(upstream, policy):
    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            sys.stderr.write(f"[{upstream.name}] {format % args}\n")

        def respond(self, status, headers, data):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def deny(self, reason):
            self.log_message("DENY %s %s (%s)", self.command, self.path, reason)
            msg = f"gitea-proxy: denied: {reason}\n".encode()
            self.respond(403, [("Content-Type", "text/plain")], msg)

        def handle_any(self):
            body = read_body(self)
            kind, reason = policy.decide(
                self.command, self.path, self.headers.get("Content-Encoding"), body
            )
            if kind is None:
                return self.deny(reason)
            if kind == "api":
                auth = "token " + upstream.token
            else:
                creds = base64.b64encode(f"agent:{upstream.token}".encode()).decode()
                auth = "Basic " + creds

            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
            headers["Authorization"] = auth
            headers["Content-Length"] = str(len(body))
            if upstream.url.scheme == "https":
                conn = http.client.HTTPSConnection(
                    upstream.url.hostname,
                    upstream.url.port or 443,
                    context=ssl.create_default_context(),
                    timeout=120,
                )
            else:
                conn = http.client.HTTPConnection(
                    upstream.url.hostname, upstream.url.port or 80, timeout=120
                )
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
            except OSError as e:
                return self.deny(f"upstream error: {e}")
            finally:
                conn.close()

            self.log_message("ALLOW %s %s -> %d", self.command, self.path, resp.status)
            self.respond(
                resp.status,
                [
                    (k, v)
                    for k, v in resp.getheaders()
                    if k.lower() not in HOP_BY_HOP and k.lower() != "set-cookie"
                ],
                data,
            )

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_any

    return Proxy


def load_config(path):
    """Parse the config file into (listen address, [Upstream])."""
    with open(path) as f:
        raw = json.load(f)
    listen = raw.get("listen", "127.0.0.1")
    upstreams, ports = [], set()
    for u in raw["upstreams"]:
        url = urlsplit(u["url"].rstrip("/"))
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError(f"{u['name']}: url must be http(s)://host[:port]")
        if url.path:
            raise ValueError(f"{u['name']}: Gitea under a sub-path is not supported")
        port = int(u["port"])
        if port in ports:
            raise ValueError(f"{u['name']}: port {port} used twice")
        ports.add(port)
        with open(os.path.expanduser(u["tokenFile"])) as f:
            token = f.read().strip()
        if not token:
            raise ValueError(f"{u['name']}: token file {u['tokenFile']} is empty")
        upstreams.append(
            Upstream(
                name=u["name"],
                url=url,
                port=port,
                token=token,
                repos=tuple(u["repos"]),
                push_prefix=u.get("pushPrefix", "claude/"),
            )
        )
    if not upstreams:
        raise ValueError("no upstreams configured")
    return listen, upstreams


def serve(listen, upstreams):
    """Start one listener per upstream in background threads; return the servers."""
    servers = []
    for u in upstreams:
        server = ThreadingHTTPServer(
            (listen, u.port), make_handler(u, Policy(u.repos, u.push_prefix))
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        print(
            f"gitea-proxy: {listen}:{server.server_address[1]} -> {u.url.geturl()}"
            f" repos {', '.join(u.repos)}, push {u.push_prefix}*",
            file=sys.stderr,
        )
    return servers


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    listen, upstreams = load_config(args.config)
    serve(listen, upstreams)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
