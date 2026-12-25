"""The model file: reading its header, and scoring with the published code."""
import gzip
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import numpy as np


def header(model):
    if model[:2] == b"\x1f\x8b":
        model = gzip.decompress(model)
    length, = struct.unpack_from("<I", model)
    return json.loads(model[4:4 + length])


def score(model, x):
    """Scores the numbers of programs with the library itself, so that what is judged is what browsers will calculate."""
    with tempfile.TemporaryDirectory() as folder:
        paths = [Path(folder, name) for name in ("model.bin", "numbers.f32", "scores.f64")]
        paths[0].write_bytes(model)
        np.ascontiguousarray(x, np.float32).tofile(paths[1])
        subprocess.run(["bun", Path(__file__).with_name("score.ts"), *paths], check=True)
        return np.fromfile(paths[2])
