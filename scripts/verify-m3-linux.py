#!/usr/bin/env python3
"""Run Linux M3 acceptance entirely inside fresh mount, network, PID and user namespaces."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
PEER = ["nsenter", "--net=/run/netns/dl-peer", "--"]
CHILDREN = []


def sandbox():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mihomo", required=True, type=Path)
    parser.add_argument("--kernel-only", action="store_true")
    parser.add_argument("--sidecars", type=Path, required=True)
    parser.add_argument("--daemon", type=Path, default=ROOT / "target/debug/directlinkd")
    args = parser.parse_args()
    cmd = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--cap-add", "ALL",
           "--die-with-parent", "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
           "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
           "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
           "--dev", "/dev", "--dev-bind", "/dev/net/tun", "/dev/net/tun", "--proc", "/proc",
           "--tmpfs", "/etc", "--tmpfs", "/var", "--tmpfs", "/run", "--tmpfs", "/tmp", "--dir", "/sys",
           "--ro-bind", str(args.mihomo.resolve()), "/mihomo", "--ro-bind", str(args.daemon.resolve()), "/dl",
           "--ro-bind", str(args.sidecars.resolve()), "/bins", "--ro-bind", str(Path(__file__).resolve()), "/spec.py",
           "--ro-bind", str(ROOT / "scripts/m3_mock_igd.py"), "/mock-igd.py",
           "--chdir", "/tmp", "/usr/bin/python3", "/spec.py"]
    if args.kernel_only:
        cmd.append("--kernel-only")
    os.execvp(cmd[0], cmd)


def run(args, env=None, data=None):
    # Keep all third-party diagnostics inside the fixture. Raw node/config/invite output can include secrets.
    result = subprocess.run(args, env=env, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    if result.returncode:
        raise RuntimeError("fixture subprocess failed")
    return result.stdout


def spawn(args, env=None):
    child = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    CHILDREN.append(child)
    return child


def wait_for(label, job, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = job()
            if value:
                return value
        except (OSError, ValueError, RuntimeError, KeyError):
            pass
        time.sleep(.3)
    raise RuntimeError("timed out checking " + label)


def scenario():
    os.umask(0o077)
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:4])
    for args in [["ip", "link", "set", "lo", "up"], ["ip", "netns", "add", "dl-peer"],
                 ["ip", "link", "add", "dla", "type", "veth", "peer", "name", "dlb"],
                 ["ip", "link", "set", "dlb", "netns", "dl-peer"],
                 ["ip", "addr", "add", "192.0.2.1/24", "brd", "+", "dev", "dla"],
                 ["ip", "link", "set", "dla", "up"],
                 PEER + ["ip", "link", "set", "lo", "up"],
                 PEER + ["ip", "addr", "add", "192.0.2.2/24", "brd", "+", "dev", "dlb"],
                 PEER + ["ip", "link", "set", "dlb", "up"],
                 ["ip", "addr", "add", "10.23.0.1/32", "dev", "lo"],
                 PEER + ["ip", "addr", "add", "10.23.0.2/32", "dev", "lo"],
                 ["ip", "route", "add", "10.23.0.2/32", "via", "192.0.2.2"],
                 PEER + ["ip", "route", "add", "10.23.0.1/32", "via", "192.0.2.1"],
                 ["ip", "route", "add", "default", "via", "192.0.2.2"],
                 PEER + ["ip", "route", "add", "default", "via", "192.0.2.1"]]:
        run(args)
    Path("/etc/passwd").write_text("root:x:0:0:root:/tmp/fixture-user:/bin/bash\n")
    Path("/etc/nsswitch.conf").write_text("hosts: files dns\n")
    Path("/etc/hosts").write_text("127.0.0.1 localhost\n")
    base = dict(os.environ, DIRECTLINK_SIDECAR_DIR="/bins")
    env_a = dict(base, DIRECTLINK_HOME="/tmp/a", XDG_CONFIG_HOME="/tmp/config-a")
    env_b = dict(base, DIRECTLINK_HOME="/tmp/b", XDG_CONFIG_HOME="/tmp/config-b")
    cfg = Path("/tmp/config-a/mihomo")
    cfg.mkdir(parents=True)
    token = secrets.token_urlsafe(32)
    old = "192.0.2.0/24"
    mihomo = {"external-controller": "127.0.0.1:19090", "secret": token, "mode": "direct", "log-level": "warning",
              "interface-name": "dla", "tun": {"enable": True, "device": "dl-test-tun", "stack": "system",
              "auto-route": True, "route-exclude-address": [old]}}
    (cfg / "config.yaml").write_text(json.dumps(mihomo))
    spawn(["/mihomo", "-d", str(cfg), "-f", str(cfg / "config.yaml")], env_a)

    def controller(path="/configs", patch=None):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", 19090, timeout=2)) as h:
            h.request("GET" if patch is None else "PATCH", path, None if patch is None else json.dumps(patch),
                      {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            res = h.getresponse()
            assert 200 <= res.status < 300
            raw = res.read()
            return json.loads(raw) if raw else {}
    wait_for("isolated Mihomo controller", lambda: controller()["tun"]["enable"])
    run(["ip", "link", "show", "dl-test-tun"])
    # Unreachable bootstrap fixture. LAN discovery is the only direct connector supplied by DirectLink.
    listeners = ["--listen", "tcp://0.0.0.0:11010", "--listen", "udp://0.0.0.0:11010"]
    run(["/dl", "init", "--name", "node-a", "--relay", "tcp://198.51.100.10:21010"] + listeners, env_a)
    invite = run(["/dl", "pair", "create"], env_a)
    run(PEER + ["/dl", "pair", "join", "--name", "node-b"] + listeners, env_b, invite)
    for folder in ("/tmp/a", "/tmp/b"):
        profile = Path(folder) / "config.toml"
        config = profile.read_text()
        assert "upnp = false" in config
        profile.write_text(config.replace("upnp = false", "upnp = true").replace("direct_cidrs = []", 'direct_cidrs = ["10.23.0.0/24"]'))
    spawn(PEER + ["/usr/bin/python3", "/mock-igd.py", "192.0.2.2", "192.0.2.1", "10.23.0.1"])
    spawn(["/usr/bin/python3", "/mock-igd.py", "192.0.2.1", "192.0.2.2", "10.23.0.2"])
    b = spawn(PEER + ["/dl", "up"], env_b)
    a = spawn(["/dl", "up"], env_a)

    def status():
        return json.loads(run(["/dl", "status", "--json"], env_a))

    def exclusions_ready():
        a = status().get("acceleration") or {}
        return a.get("proxy", {}).get("state") == "verified"
    try:
        wait_for("guard readback", exclusions_ready)
    except RuntimeError:
        summary = status()
        acc = summary.get("acceleration") or {}
        print("Fixture state", summary.get("state"), "guard", acc.get("proxy", {}).get("state"),
              "discovery", acc.get("discovery", {}).get("gateway"), "daemon exits", a.poll(), b.poll(), flush=True)
        raise
    exclusions = controller()["tun"]["route-exclude-address"]
    assert set([old, "198.51.100.10/32", "10.144.0.0/16", "10.23.0.0/24"]) <= set(exclusions)
    assert len(exclusions) == len(set(exclusions))
    assert b"dev dla" in run(["ip", "route", "get", "198.51.100.10"])
    print("Mihomo TUN enabled; authenticated controller readback, original exclusions and physical route verified.", flush=True)

    def p2p():
        s = status()
        return any(p["hostname"] == "node-b" and p["cost"].lower() == "p2p" for p in s["peers"]) and \
            s["acceleration"]["discovery"]["owned_connectors"] >= 1
    wait_for("signed LAN discovery and P2P", p2p, 35)
    run(PEER + ["/dl", "expose", "enable", "ssh"], env_b)
    spawn(PEER + ["/usr/bin/python3", "-c",
          "import socket,pathlib;s=socket.socket();s.bind(('127.0.0.1',22));s.listen();pathlib.Path('/tmp/echo-ready').touch()\n"
          "while True:\n c,_=s.accept()\n with c: c.sendall(c.recv(32))"])
    wait_for("service listener", lambda: Path("/tmp/echo-ready").exists())
    port = int(run(["/dl", "connect", "node-b", "ssh"], env_a).strip().split(b":")[1])
    def echo():
        with socket.create_connection(("127.0.0.1", port), timeout=2) as stream:
            nonce = secrets.token_bytes(24)
            stream.sendall(nonce)
            return stream.recv(32) == nonce
    try:
        wait_for("service round trip", echo, 20)
    except RuntimeError:
        for prefix, env in (([], env_a), (PEER, env_b)):
            sv=json.loads(run(prefix + ["/dl","status","--json"],env))
            print("Echo fixture", sv["state"], sv.get("whitelist"), (sv.get("acceleration") or {}).get("discovery"), len(sv.get("forwards",[])),
                  [(p.get("hostname"),p.get("cost")) for p in sv.get("peers",[])], flush=True)
        raise
    assert all(c.get("metadata", {}).get("destinationIP") != "198.51.100.10"
               for c in controller("/connections").get("connections") or [])
    print("Two EasyTier peers report P2P; one authenticated LAN connector and a TCP service round trip verified.", flush=True)
    def campus_ready():
        for env, prefix, destination in ((env_a, [], "10.23.0.2"), (env_b, PEER, "10.23.0.1")):
            view = json.loads(run(prefix + ["/dl", "status", "--json"], env))
            result = view["acceleration"]["discovery"]
            if result["gateway"] != "mapped" or not all(f"{p}://{destination}:11010" in result["connectors"] for p in ("tcp", "udp")):
                return False
            assert "mapped_listeners" not in (Path(env["DIRECTLINK_HOME"]) / "easytier.toml").read_text()
            assert "41110" in view["whitelist"]["tcp_ports"] and view["whitelist"]["udp_ports"] == ["0"]
        return True
    try:
        wait_for("WAN exchange over EasyTier and scoped IGD mappings", campus_ready, 45)
    except RuntimeError:
        for prefix, env in (([], env_a), (PEER, env_b)):
            view = json.loads(run(prefix + ["/dl", "status", "--json"], env))
            print("Fixture discovery", view.get("state"), (view.get("acceleration") or {}).get("discovery"), flush=True)
        raise
    print("Two mock IGDs leased TCP/UDP 11010; both real peers learned the opposite WAN only through the overlay.", flush=True)
    # Simulate a reload in this controller, then require the next 30-second review to heal it.
    controller(patch={"tun": {"enable": True, "route-exclude-address": [old]}})
    wait_for("periodic repair", lambda: "198.51.100.10/32" in controller()["tun"].get("route-exclude-address", []), 38)
    print("Periodic guard repaired the isolated controller after a reload.", flush=True)
    run(PEER + ["ip", "link", "set", "dlb", "down"])
    wait_for("owned connectors retired", lambda: status()["acceleration"]["discovery"]["owned_connectors"] == 0, 48)
    print("LAN loss retired this instance's connector leases.", flush=True)
    run(PEER + ["ip", "link", "set", "dlb", "up"])
    # The test LAN uses static routes. Restore the routes Linux withdraws with the
    # link just as DHCP/NetworkManager would do on a real reconnection.
    for prefix, gw, remote in (([], "192.0.2.2", "10.23.0.2"), (PEER, "192.0.2.1", "10.23.0.1")):
        run(prefix + ["ip", "route", "replace", "default", "via", gw])
        run(prefix + ["ip", "route", "replace", remote + "/32", "via", gw])
    try:
        wait_for("renewed leases", campus_ready, 55)
    except RuntimeError:
        for prefix,env in (([],env_a),(PEER,env_b)):
            v=json.loads(run(prefix+["/dl","status","--json"], env))
            print("Link recovery", v["state"], (v.get("acceleration") or {}).get("discovery"),
                  [(p["hostname"],p["cost"],p.get("lat_ms"),p.get("loss_rate")) for p in v.get("peers",[])], flush=True)
            local = "192.0.2.2" if prefix else "192.0.2.1"
            remote = "192.0.2.1" if prefix else "192.0.2.2"
            print("Fixture route",run(prefix+["ip","route","get",remote],env).decode().strip(),flush=True)
            for ip,port in ((remote,11010),("127.0.0.1",41110)):
                test = subprocess.run(prefix + ["/usr/bin/python3","-c",
                    f"import socket;socket.create_connection(('{ip}',{port}),2).close()"],env=env,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                print("Fixture TCP reachable",ip,port,test.returncode==0,flush=True)
            # Local readback uses only the test profile's own generated metadata.
            if prefix:
                print("Fixture links",run(prefix+["ip","-o","-4","addr"],env).decode().strip(),flush=True)
        try:
            port = int(run(["/dl", "connect", "node-b", "ssh"], env_a).strip().split(b":")[1])
            print("Reconnected service echo",echo(), flush=True)
        except (OSError,RuntimeError):
            print("Reconnected service echo timed out", flush=True)
        raise
    for daemon in (a, b):
        daemon.terminate()
        daemon.wait(timeout=15)
    for wan in ("10.23.0.1", "10.23.0.2"):
        assert json.loads(Path("/tmp/igd-" + wan).read_text()) == {}
    print("Shutdown removed the owned IGD mappings from both routers.", flush=True)


def kernel_peer():
    os.umask(0o077)
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:4])
    for args in (["link","set","lo","up"], ["link","add","uplink","type","dummy"],
                 ["addr","add","192.0.2.2/24","dev","uplink"], ["link","set","uplink","up"],
                 ["route","add","default","dev","uplink"]):
        run(["ip"]+args)
    env=dict(os.environ,DIRECTLINK_KERNEL_TUN="1",DIRECTLINK_SIDECAR_DIR="/bins",DIRECTLINK_HOME="/tmp/kernel-node")
    created=run(["/dl","init","--name","kernel-test","--relay","tcp://198.51.100.10:21010"], env)
    virtual_ip=created.split()[-1].decode()
    proc=spawn(["/dl","up"],env)
    def addresses():
        view=json.loads(run(["ip","-j","-4","addr","show"]))
        return {a["local"] for d in view for a in d.get("addr_info",[])}
    wait_for("kernel TUN virtual address", lambda: virtual_ip in addresses())
    s=json.loads(run(["/dl","status","--json"],env))
    assert s["state"]=="up" and s["whitelist"]=={"tcp_ports":["0"],"udp_ports":["0"]}
    proc.terminate()
    proc.wait(timeout=15)
    wait_for("kernel TUN release",lambda:virtual_ip not in addresses())
    print("Kernel TUN acquired and released the node address with both service whitelists closed.",flush=True)

if __name__ == "__main__":
    if Path(__file__) != Path("/spec.py"):
        sandbox()
    try:
        if "--kernel-only" in sys.argv:
            kernel_peer()
        else:
            scenario()
    finally:
        for child in reversed(CHILDREN):
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()

