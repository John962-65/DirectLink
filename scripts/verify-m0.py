"""Verify EasyTier Zero-TUN transport on this host or in two isolated Linux containers."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import uuid

from m0_peer import PHASES, stop_process

SCRIPTS = Path(__file__).resolve().parent
IMAGE = "python:3.13-slim@sha256:6771159cd4fa5d9bba1258caf0b82e6b73458c694d178ad97c5e925c2d0e1a91"


def protect_tempdir(directory):
    if os.name == "nt":
        # Restrict inherited access before any credential is written, including on older Python.
        identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"])
        sid = re.search(rb"S-1-[0-9-]+", identity).group().decode("ascii")
        subprocess.run(["icacls", str(directory), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
                       check=True, stdout=subprocess.DEVNULL)


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def verify(containers):
    if containers and not sys.platform.startswith("linux"):
        raise RuntimeError("--docker uses the native Linux sidecar; run it on a Linux host")
    binaries = Path(subprocess.check_output(["node", SCRIPTS / "fetch-easytier.mjs"], text=True).strip())
    with contextlib.ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="directlink-m0-")))
        protect_tempdir(work)
        with os.fdopen(os.open(work / "identity.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump({"name": "m0-" + uuid.uuid4().hex, "secret": secrets.token_hex(32)}, file)
        if containers:
            network = docker("network", "create", "--internal", "directlink-m0-" + uuid.uuid4().hex)
            stack.callback(docker, "network", "rm", network)
        workers = []
        try:
            for side in ("A", "B"):
                if containers:
                    ident = docker(
                        "create", "--network", network, "--user", f"{os.getuid()}:{os.getgid()}",
                        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
                        "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777",
                        "--mount", f"type=bind,src={work},dst=/case",
                        "--mount", f"type=bind,src={binaries},dst=/sidecars,readonly",
                        "--mount", f"type=bind,src={SCRIPTS / 'm0_peer.py'},dst=/m0_peer.py,readonly",
                        IMAGE, "python", "-u", "/m0_peer.py", "/case", "/sidecars", side, "--docker",
                    )
                    stack.callback(docker, "rm", "-f", ident)
                    cmd = ["docker", "start", "-a", ident]
                else:
                    cmd = [sys.executable, "-u", SCRIPTS / "m0_peer.py", work, binaries, side]
                workers.append(subprocess.Popen(cmd))
            statuses = [proc.wait(timeout=100) for proc in workers]
            if any(statuses):
                raise RuntimeError(f"peer fixture exit codes {statuses}")
        finally:
            (work / "stop").touch()
            for proc in workers:
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    stop_process(proc)
    print(f"PASS  {len(PHASES) * 8} tunnel probes; test nodes and temporary configuration removed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", action="store_true", help="give each peer its own Linux network namespace")
    args = parser.parse_args()
    try:
        verify(args.docker)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL  {error}")
