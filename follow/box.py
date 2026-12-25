"""Turns files from strangers into numbers. They are never run, only read, and that in a container without network, without rights and without a place to write to."""
import base64
import json
import os
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

import numpy as np

import data

ROOT = Path(__file__).parent.parent
IMAGE = "docker.io/oven/bun@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8"  # 1.5.0
CONTAINER = [
    "podman", "run", "--interactive", "--attach", "stdin", "--attach", "stdout", "--rm", "--timeout", "60", "--network", "none", "--http-proxy=false", "--read-only", "--read-only-tmpfs=false",
    "--cap-drop", "all", "--security-opt", "no-new-privileges", "--user", "65534:65534", "--memory", "1g", "--memory-swap", "1g", "--pids-limit", "100", "--ulimit", "core=0:0", "--log-driver", "none",
    "--volume", f"{ROOT}/src:/w/src:ro", "--volume", f"{ROOT}/follow:/w/follow:ro", IMAGE,
]
COMMAND = [*CONTAINER, "bun", "--smol", "/w/follow/box.ts"]
LARGEST = 30 << 20  # Bytes. The library judges no larger programs.


class Program(NamedTuple):
    name: str  # in the archive. Empty for a program that came on its own.
    size: int
    sha256: str
    numbers: np.ndarray


def programs(file):
    """The Windows programs in a file, or None if it breaks its container. Each file gets one of its own, so that a hostile file cannot change what comes out of the next."""
    with open(os.memfd_create("file"), "r+b", 0) as pipe:  # in memory only
        pipe.write(file)
        pipe.seek(0)
        with subprocess.Popen(COMMAND, stdin=pipe, stdout=subprocess.PIPE) as container:
            answer = container.stdout.read(1 << 20)
    if container.returncode in (125, 126, 127):
        raise RuntimeError("The container did not start")
    try:
        found = [_program(**one) for one in json.loads(answer)]
    except Exception:  # there are many ways to answer nonsense
        return None
    return found if len(found) <= 2 else None


def _program(name, size, sha256, numbers):
    """What comes out of the container is not to be believed, because hostile files went in."""
    numbers = np.frombuffer(base64.b64decode(numbers, validate=True), "<f4")
    if not (isinstance(name, str) and isinstance(size, int) and 0 < size <= LARGEST and re.fullmatch("[0-9a-f]{64}", sha256)
            and len(numbers) == data.LENGTH and np.isfinite(numbers).all() and data.in_place(numbers[None], np.array([size])).all()):
        raise ValueError("not a program")
    return Program(name[-260:], size, sha256, numbers)  # In the store, all names take as much memory as the longest.
