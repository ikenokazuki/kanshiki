"""The model file: writing it, reading its header, and scoring with the published code."""
import gzip
import json
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import numpy as np

import data


def pack(models, line, knows_until):
    """Turns the average of some LightGBM models into one file for src/model.ts, which compares the numbers of a program, not the steps."""
    entries, starts = [], []  # a branch: (column, edge), jump. A leaf: None, value.

    def walk(node):
        if "split_feature" not in node:
            entries.append((None, node["leaf_value"] / len(models)))
            return 1
        assert node["decision_type"] == "<=" and node["missing_type"] == "None"
        at, i = len(entries), node["split_feature"]
        entries.append(None)
        left = walk(node["left_child"])
        assert left < 256
        entries[at] = (int(data.COLUMNS[i]), float(data.EDGES[i][int(node["threshold"])])), left
        return 1 + left + walk(node["right_child"])

    for m in models:
        for tree in m.dump_model()["tree_info"]:
            starts.append(len(entries))
            walk(tree["tree_structure"])
    places = {threshold: i for i, threshold in enumerate(sorted({t for t, _ in entries if t}))}
    columns = Counter(column for column, _ in places)
    assert len(places) < 65536
    scale = max(abs(value) for t, value in entries if not t) / 32767
    head = {
        "format": 1, "trees": len(starts), "entries": len(entries), "thresholds": len(places), "features": len(columns), "scale": scale,
        "line": line, "serial": 0, "key": 0, "made": "", "knowsUntil": knows_until,
    }
    text = json.dumps(head).encode()
    text += b" " * (-len(text) % 4)
    return b"".join([
        struct.pack("<I", len(text)), text, np.array([edge for _, edge in places], "<f4").tobytes(), np.array(starts, "<u4").tobytes(),
        np.array([places[t] if t else round(value / scale) & 0xffff for t, value in entries], "<u2").tobytes(),
        np.array(sorted(columns), "<u2").tobytes(), np.array([columns[c] for c in sorted(columns)], "<u2").tobytes(),
        np.array([jump if t else 0 for t, jump in entries], np.uint8).tobytes(),
    ])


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
