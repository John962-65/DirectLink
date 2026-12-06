"""One of the two local test endpoints started by verify-m0.py."""

import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time
import uuid

LOOPBACK = "127.0.0.1"
VIRTUAL_IP = {"A": "10.144.0.1", "B": "10.144.0.2"}
PROTOCOLS = {"tcp": socket.SOCK_STREAM, "udp": socket.SOCK_DGRAM}
SERVICES = ("selected", "other")
# Each tuple specifies which services A and B accept from their peer.
PHASES = [
    ("initially closed", (), ()),
    ("A TCP / B UDP", ("tcp",), ("udp",)),
    ("both protocols", ("tcp", "udp"), ("tcp", "udp")),
    ("A UDP / B TCP", ("udp",), ("tcp",)),
    ("revoked", (), ()),
]
NONCE_SIZE = 16


def wait_file(path):
    deadline = time.monotonic() + 30
    while not path.exists():
        if (path.parent / "stop").exists():
            raise RuntimeError("peer stopped")
        if time.monotonic() > deadline:
            raise RuntimeError(f"timed out waiting for {path.name}")
        time.sleep(0.05)


def synchronize(work, step, side, other):
    (work / f"{step}-{side}").touch()
    wait_file(work / f"{step}-{other}")


def free_port(protocol, address=LOOPBACK):
    with socket.socket(socket.AF_INET, PROTOCOLS[protocol]) as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


class TcpEcho(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(6)
        self.server.deliveries.append(1)
        data = self.rfile.read(NONCE_SIZE)
        if data:
            self.wfile.write(self.server.tag + data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.deliveries.append(1)
        sock.sendto(self.server.tag + data, self.client_address)


def echo_server(stack, protocol):
    server_type, handler = (
        (socketserver.ThreadingTCPServer, TcpEcho) if protocol == "tcp"
        else (socketserver.UDPServer, UdpEcho)
    )
    server = stack.enter_context(server_type((LOOPBACK, 0), handler))
    server.tag = secrets.token_bytes(8)
    server.deliveries = []
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    stack.callback(thread.join)
    stack.callback(server.shutdown)
    return server


def probe(protocol, port, tag, allowed):
    payload = secrets.token_bytes(NONCE_SIZE)
    expected = tag + payload
    with socket.socket(socket.AF_INET, PROTOCOLS[protocol]) as sock:
        sock.settimeout(5 if allowed else 1.3)
        # The local forward must accept the socket even in a negative TCP case.
        sock.connect((LOOPBACK, port))
        reply = bytearray()
        try:
            sock.sendall(payload)
            while len(reply) < len(expected):
                chunk = sock.recv(256)
                if not chunk:
                    break
                reply.extend(chunk)
                if protocol == "udp":
                    break
        except (socket.timeout, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            if allowed:
                raise RuntimeError("echo timed out or connection reset") from None
    if allowed and reply != expected:
        raise RuntimeError("echo payload or remote endpoint tag mismatch")
    if not allowed and reply:
        raise RuntimeError("disabled service returned data")


def stop_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


class Node:
    def __init__(self, stack, work, binaries, side, carrier, peer_endpoint):
        self.side = side
        self.instance = str(uuid.uuid4())
        self.listener = free_port("tcp", carrier)
        self.rpc = free_port("tcp")
        while self.rpc == self.listener:
            self.rpc = free_port("tcp")
        suffix = ".exe" if os.name == "nt" else ""
        self.cli = binaries / f"easytier-cli{suffix}"
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("ET_")}
        directory = work / side
        directory.mkdir(mode=0o700)
        self.config = directory / "easytier.toml"
        identity = json.loads((work / "identity.json").read_text())
        # The on-host fixture has only a loopback carrier. Docker uses its own Ethernet interface.
        bind_device = "false" if carrier == LOOPBACK else "true"
        with os.fdopen(os.open(self.config, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            file.write(f'''instance_id = "{self.instance}"
instance_name = "M0-{side}"
hostname = "M0-{side}"
ipv4 = "{VIRTUAL_IP[side]}/16"
dhcp = false
listeners = ["tcp://{carrier}:{self.listener}"]
stun_servers = []
stun_servers_v6 = []
tcp_whitelist = ["0"]
udp_whitelist = ["0"]

[network_identity]
network_name = "{identity['name']}"
network_secret = "{identity['secret']}"

[flags]
no_tun = true
use_smoltcp = true
bind_device = {bind_device}
latency_first = true
need_p2p = true
enable_kcp_proxy = true
private_mode = true
enable_ipv6 = false
disable_upnp = true
disable_tcp_hole_punching = true
disable_udp_hole_punching = true
''')
            if peer_endpoint:
                file.write(f'\n[[peer]]\nuri = "tcp://{peer_endpoint}"\n')
        self.process = subprocess.Popen(
            [binaries / f"easytier-core{suffix}", "-c", self.config, "-r", f"{LOOPBACK}:{self.rpc}",
             "--machine-id", str(uuid.uuid4())],
            cwd=directory, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        stack.callback(stop_process, self.process)

    def command(self, *args):
        if self.process.poll() is not None:
            raise RuntimeError(f"M0-{self.side} sidecar exited ({self.process.returncode})")
        result = subprocess.run(
            [self.cli, "-p", f"{LOOPBACK}:{self.rpc}", "-i", self.instance, "-o", "json", *args],
            env=self.env, capture_output=True, text=True, timeout=5, check=True,
        )
        return result.stdout

    def wait_for_peer(self, other):
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                rows = json.loads(self.command("peer"))
                if any(row["hostname"] == f"M0-{other}" and row["ipv4"] == VIRTUAL_IP[other]
                       and row["cost"].lower() == "p2p" for row in rows):
                    return
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass
            time.sleep(0.25)
        raise RuntimeError(f"M0-{self.side} did not find M0-{other} as a direct peer")

    def add_forwards(self, destination, services):
        local_ports = {}
        expected = set()
        for (protocol, service), port in services.items():
            local = free_port(protocol)
            self.command("port-forward", "add", protocol, f"{LOOPBACK}:{local}", f"{destination}:{port}")
            local_ports[protocol, service] = local
            expected.add((0 if protocol == "tcp" else 1, LOOPBACK, local, destination, port))
        actual = set()
        for rule in json.loads(self.command("port-forward", "list"))["cfgs"]:
            bind, dest = rule["bind_addr"], rule["dst_addr"]
            actual.add((rule["socket_type"], str(ipaddress.IPv4Address(bind["ip"]["Ipv4"]["addr"])),
                        bind["port"], str(ipaddress.IPv4Address(dest["ip"]["Ipv4"]["addr"])), dest["port"]))
        if actual != expected:
            raise RuntimeError("registered forwards differ from requested loopback bindings")
        return local_ports


def run_peer(work, binaries, side, docker):
    other = "B" if side == "A" else "A"
    carrier = socket.gethostbyname(socket.gethostname()) if docker else LOOPBACK
    with contextlib.ExitStack() as stack:
        other_file = work / f"services-{other}.json"
        endpoint = None
        if side == "B":
            wait_file(other_file)
            endpoint = json.loads(other_file.read_text())["endpoint"]
        node = Node(stack, work, binaries, side, carrier, endpoint)
        servers = {}
        offers = []
        for protocol in PROTOCOLS:
            for service in SERVICES:
                server = echo_server(stack, protocol)
                port = server.server_address[1]
                probe(protocol, port, server.tag, True)
                servers[protocol, service] = server
                offers.append([protocol, service, port, server.tag.hex()])
        manifest = {"endpoint": f"{carrier}:{node.listener}", "offers": offers}
        staging = work / f"services-{side}.tmp"
        staging.write_text(json.dumps(manifest))
        staging.replace(work / f"services-{side}.json")

        wait_file(other_file)
        remote_offers = json.loads(other_file.read_text())["offers"]
        node.wait_for_peer(other)
        remote_ports = {(p, s): port for p, s, port, _ in remote_offers}
        forwards = node.add_forwards(VIRTUAL_IP[other], remote_ports)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=4))
        deliveries = {key: 1 for key in servers}  # One direct health check per backend.
        previous = ()
        for index, (phase, ports_a, ports_b) in enumerate(PHASES):
            own, remote = (ports_a, ports_b) if side == "A" else (ports_b, ports_a)
            expected = {}
            for protocol in PROTOCOLS:
                port = str(servers[protocol, "selected"].server_address[1]) if protocol in own else "0"
                if (protocol in own) != (protocol in previous):
                    node.command("whitelist", f"set-{protocol}", port)
                expected[f"{protocol}_ports"] = [port]
            if json.loads(node.command("whitelist", "show")) != expected:
                raise RuntimeError(f"{phase}: active whitelist differs from requested ports")
            previous = own
            synchronize(work, f"ready-{index}", side, other)
            pending = []
            for protocol, service, _, tag in remote_offers:
                allowed = service == "selected" and protocol in remote
                port = forwards[protocol, service]
                pending.append((protocol, service, pool.submit(probe, protocol, port, bytes.fromhex(tag), allowed)))
            for protocol, service, future in pending:
                try:
                    future.result()
                except Exception as error:
                    raise RuntimeError(f"{phase}, {side} -> {other} {protocol} {service}: {error}") from error
            synchronize(work, f"sent-{index}", side, other)
            for (protocol, service), server in servers.items():
                deliveries[protocol, service] += int(protocol in own and service == "selected")
                if len(server.deliveries) != deliveries[protocol, service]:
                    raise RuntimeError(f"{phase}, {side} {protocol} {service}: unexpected backend delivery count")
            synchronize(work, f"checked-{index}", side, other)
            if side == "A":
                print(f"PASS  {phase} (8 tunnel probes)", flush=True)
        node.wait_for_peer(other)
        if os.name == "posix" and stat.S_IMODE(node.config.stat().st_mode) != 0o600:
            raise RuntimeError("sidecar config permissions changed during runtime updates")
        synchronize(work, "finished", side, other)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("side", choices=("A", "B"))
    parser.add_argument("--docker", action="store_true")
    args = parser.parse_args()
    try:
        run_peer(args.work, args.binaries, args.side, args.docker)
    except Exception as error:
        (args.work / "stop").touch()
        sys.exit(f"FAIL  {args.side}: {error}")
