#!/usr/bin/env python3
"""Exercise the shipped CLI inside disposable network, PID and mount namespaces."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time


def isolate():
    root = Path(__file__).resolve().parents[1]
    daemon = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else root / "target/release/directlinkd"
    sidecars = root / ".directlink/easytier/2.6.4/linux-x64"
    flags = ["bwrap", "--unshare-all", "--die-with-parent", "--clearenv",
             "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
             "--uid", "0", "--gid", "0", "--cap-add", "ALL",
             "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
             "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
             "--symlink", "usr/sbin", "/sbin", "--proc", "/proc", "--dev", "/dev",
             "--tmpfs", "/tmp", "--tmpfs", "/etc", "--dir", "/run", "--dir", "/sys",
             "--ro-bind", str(daemon), "/dl", "--ro-bind", str(sidecars), "/bins",
             "--ro-bind", str(Path(__file__).resolve()), "/verify.py"]
    os.execvp(flags[0], [*flags, "/usr/bin/python3", "/verify.py"])


def run():
    os.umask(0o077)
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:4])
    peer = ["nsenter", "--net=/run/netns/peer", "--"]
    def call(args, **opts):
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=45, **opts)
    for args in [
            ["ip", "link", "set", "lo", "up"], ["ip", "netns", "add", "peer"],
            ["ip", "link", "add", "testa", "type", "veth", "peer", "name", "testb"],
            ["ip", "link", "set", "testb", "netns", "peer"],
            ["ip", "link", "set", "testa", "up"], [*peer, "ip", "link", "set", "lo", "up"],
            [*peer, "ip", "link", "set", "testb", "up"],
            ["ip", "addr", "add", "192.0.2.1/24", "dev", "testa"],
            [*peer, "ip", "addr", "add", "192.0.2.2/24", "dev", "testb"],
            ["ip", "route", "add", "default", "via", "192.0.2.2"]]:
        call(args)
    Path("/etc/passwd").write_text("root:x:0:0:test:/tmp/fixture-person:/bin/sh\n")
    Path("/etc/hosts").write_text("127.0.0.1 localhost\n192.0.2.2 relay.example.com\n")
    env = dict(os.environ, DIRECTLINK_SIDECAR_DIR="/bins", XDG_CONFIG_HOME="/tmp/test-config")
    token = secrets.token_urlsafe(32)
    names = ["example-node-a", "example-node-b", "example-private-network"]
    requests = []
    class Controller(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.headers.get("Authorization") != "Bearer " + token:
                self.send_error(401)
                return
            requests.append(self.path)
            if self.path == "/configs":
                data = {"tun": {"enable": True, "device": "testa"}}
            elif self.path == "/connections":
                data = {"connections": [{"metadata": {"destinationIP": "192.0.2.2"}, "chains": [token, "private-group"]},
                                        {"metadata": {"network": "udp", "process": "easytier-core"}, "chains": ["DIRECT", "private-group"]},
                                        {"metadata": {"host": "relay.example.com"}, "chains": []},
                                        {"metadata": {"host": "other.example.com", "processPath": "/Users/fixture-person/" + token}}]}
            else:
                self.send_error(404)
                return
            payload = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
    with contextlib.ExitStack() as stack:
        httpd = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Controller))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        stack.callback(httpd.shutdown)
        cfg = Path(env["XDG_CONFIG_HOME"]) / "clash-verge"
        cfg.mkdir(parents=True)
        (cfg / "config.yaml").write_text(json.dumps({"external-controller": "127.0.0.1:" + str(httpd.server_port), "secret": token}))
        a = ["/dl", "--home", "/tmp/a"]
        b = [*peer, "/dl", "--home", "/tmp/b"]
        listener = ["--listen", "tcp://0.0.0.0:11010"]
        call([*a, "init", "--name", names[0], "--network-name", names[2], "--relay", "tcp://relay.example.com:11010", *listener], env=env)
        invite = call([*a, "pair", "create"], env=env).strip()
        call([*b, "pair", "join", "--name", names[1], *listener], input=invite, env=env)
        def reap(child):
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        for cmd, profile in [(b, "/tmp/b"), (a, "/tmp/a")]:
            path = Path(profile) / "config.toml"
            path.write_text(path.read_text().replace("proxy_guard = true", "proxy_guard = false"))
            p = subprocess.Popen([*cmd, "up"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(reap, p)
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            try:
                status = json.loads(call([*a, "status", "--json"], env=env))
                if len(status.get("peers", [])) >= 2:
                    assert status["forwards"] == [], "internal forward in user-visible status"
                    break
            except (subprocess.CalledProcessError, ValueError):
                pass
            time.sleep(.3)
        else:
            raise RuntimeError("fixture peers did not connect")
        private = [token, invite.decode(), *names, "192.0.2.", "relay.example.com", "fixture-person", "testa",
                   Path("/tmp/a/network.credential").read_text().strip()]
        for ext in ["json", "md"]:
            path = Path("/tmp") / ("report." + ext)
            call([*a, "diagnose", "--export", str(path)], env=env)
            text = path.read_text()
            assert all(s not in text for s in private), "sensitive marker in export"
            if ext == "json":
                r = json.loads(text)
                assert r["local"]["gateway_ping"]["received"] == 10
                assert r["proxy"]["matching_connections"] == 3
                assert r["proxy"]["outbounds"] == {"proxied": 1, "direct": 1, "unknown": 1}
                assert r["proxy"]["routes"][0]["egress"] == ["mihomo_tun"]
                assert r["relays"][0]["timing"]["received"] == 3
                assert any(n["link"] == "p2p" and n["latency_ms"] is not None for n in r["tunnel"])
            else:
                assert text.count("\n## ") == 4 and "p2p" in text
                assert "DIRECT 直出 · 1 / 代理节点 · 1 / 出口未确认 · 1" in text
        assert sorted(requests) == sorted(["/connections", "/configs"] * 2)
        print("PASS: gateway 10/10, TCP relay 3/3, read-only proxy match, live P2P, both redacted formats")


if __name__ == "__main__":
    if Path(__file__) == Path("/verify.py") and Path("/dl").is_file():
        run()
    else:
        isolate()
