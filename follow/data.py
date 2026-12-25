"""The numbers of programs: how they are stored, what the model learns of them, and which publisher belongs to which group."""
import hashlib
import re
import zlib
from pathlib import Path

import numpy as np

LENGTH = 2568  # numbers per program, as src/pe.ts calculates them
SIZE, ENTROPY, SECTIONS, IMPORTS = 0, 1, slice(770, 994), slice(994, 2276)

_table = np.load(Path(__file__).with_name("columns.npz"))
COLUMNS = _table["columns"]  # the 900 numbers that the model learns. Only what src/pe.ts calculates: it leaves the rest zero, but some older files of the store have it, so a model would learn their age.
EDGES = np.split(_table["edges"], np.cumsum(_table["steps"].astype(int))[:-1])  # between them, it sees no difference


class Broken(Exception):
    """A file whose numbers cannot be right."""


def to_steps(x):
    """Turns each of the 900 numbers into its place among the edges."""
    steps = np.empty((len(x), len(COLUMNS)), np.uint8)
    for i, (column, edges) in enumerate(zip(COLUMNS, EDGES)):
        steps[:, i] = np.searchsorted(edges, x[:, column], side="left")
    return steps


def to_numbers(steps):
    """Numbers that no model can tell from those that the steps were made of."""
    x = np.zeros((len(steps), LENGTH), np.float32)
    for i, (column, edges) in enumerate(zip(COLUMNS, EDGES)):
        x[:, column] = np.append(edges, np.nextafter(edges[-1], np.float32(np.inf)))[steps[:, i]]
    return x


def load(path, *needed):
    """Reads one file of the store. Rows of `x` are the numbers of a program, rows of `steps` what the model learns of them."""
    try:
        with open(path, "rb") as f, np.load(f, allow_pickle=False) as file:
            content = {name: file[name] for name in file.files}
        if content["format"] != 1:
            raise ValueError("another format")
        if missing := [name for name in needed if name not in content]:
            raise ValueError(f"no {', '.join(missing)}")
        if "x" in content:
            x, size = content["x"], content["size"]
            if x.dtype != np.float32 or x.ndim != 2 or x.shape[1] != LENGTH or not np.isfinite(x).all():
                raise ValueError("not the numbers of programs")
            if not in_place(x, size).all():
                raise ValueError("the numbers are not where they belong")
            content |= {"steps": to_steps(x), "family": family(x)}
        for name in {"day", "left_out"} & content.keys():
            if content[name].ndim != 1 or len(content[name]) and content[name].dtype.kind != "i":
                raise ValueError(f"{name} does not hold days")
        if content["steps"].shape[1:] != (len(COLUMNS),) or any(len(a) != len(content["steps"]) for name, a in content.items() if name not in ("format", "first", "left_out")):
            raise ValueError("the parts do not fit together")
        return content
    except Exception as e:  # a damaged archive can fail in many ways
        raise Broken(f"{Path(path).name}: {e}") from e


def in_place(x, size):
    """Whether the numbers of each program fit together as src/pe.ts calculates them. Every part has a relation that breaks when the part moves.

    Without this, the model would learn how the numbers of malware are damaged. It would find all the damaged files of the week to judge by, and be published."""
    return (
        (x[:, SIZE] == size.astype(np.float32)) & (x[:, ENTROPY] > 0) & (x[:, ENTROPY] <= 8)
        & np.isclose(x[:, 519] * x[:, 520], x[:, 521], rtol=1e-5, atol=0)  # texts: how many, their average length, and all together
        & (x[:, 753] == 0x5A4D)  # the header begins with "MZ"
        & np.isclose(x[:, 991], x[:, 992] * x[:, SIZE], rtol=1e-5, atol=0)  # what follows after the last section, in bytes and as a share of the file
        & (x[:, 994] == x[:, 1252:2276].sum(1)) & (x[:, 995] == x[:, 996:1252].sum(1))  # imported functions and libraries, and the same divided among buckets
    )


def read(folder):
    """Reads the whole store: base.npz, fixed.npz and popular.npz, and what is added again and again in ordinary/ and malicious/."""
    folder = Path(folder)
    store = {
        "base": load(folder / "base.npz", "steps", "malicious", "weight", "day"), "fixed": load(folder / "fixed.npz", "steps", "first"), "popular": load(folder / "popular.npz", "x"),
        "ordinary": _ordinary([_without_numbers(load(path, "x", *SOFTWARE)) for path in sorted(folder.glob("ordinary/*.npz"))]), "notes": [],
    }
    malicious = []
    for path in sorted(folder.glob("malicious/*.npz")):
        try:
            malicious.append(_without_numbers(load(path, "x", "day", "left_out")))
        except Broken as e:  # one bad day must not stop all the weeks after it
            store["notes"].append(f"left out: {e}")
    store["malicious"] = _join(malicious, "steps", "family", "day")
    # The days of files that were left out before, because they are known as ordinary software.
    store["left_out"] = np.concatenate([np.zeros(0, int), *(file["left_out"] for file in malicious)])
    return store


def _without_numbers(file):
    del file["x"]  # large, and not needed any more
    return file


def _join(files, *names):
    return {name: np.concatenate([file[name] for file in files]) for name in names} if files else {"steps": np.zeros((0, len(COLUMNS)), np.uint8), "family": np.zeros(0, np.uint64), "day": np.zeros(0, int)}


SOFTWARE = ("day", "owner", "product", "sha256", "counts")


def _ordinary(files):
    software = _join(files, "steps", *SOFTWARE)
    _, first = np.unique(software["sha256"], return_index=True)
    software = {name: a[np.sort(first)] for name, a in software.items()}
    groups = np.array([group(owner) for owner in software["owner"]])
    # The same product can come from a publisher in another group. Then a model has learned it, and it cannot tell how that model does with software it does not know.
    learned = {name for name in map(plain, software["product"][groups == "learn"]) if len(name) >= 4}
    fit = (groups == "learn") | (software["counts"] & np.array([plain(product) not in learned for product in software["product"]]))
    return {name: a[fit] for name, a in (software | {"group": groups}).items()}


def family(x):
    """The same for programs that import the same functions, have the same kinds of sections and are about as large (within 19%).

    Without the size, most .NET programs would be one family: they all import one function and have the same three sections."""
    keys = np.concatenate([x[:, IMPORTS], x[:, SECTIONS] != 0, np.floor(4 * np.log2(np.maximum(x[:, [SIZE]], 1)))], axis=1).astype(np.float32)
    return np.array([int.from_bytes(hashlib.blake2b(key.tobytes(), digest_size=8).digest()) for key in keys], np.uint64)


def plain(name):
    return re.sub(r"[^a-z0-9]", "", name.lower()) or name.lower()


def group(owner):
    """What the software of a publisher is used for: to "learn" from, as a "gate" for new models, or only to "watch" what comes of it."""
    name = plain(owner).encode()
    if zlib.crc32(name) // 256 % 5:
        return "learn"
    return "gate" if zlib.crc32(b"group" + name) % 10 < 8 else "watch"


# Names that say nothing about which product it is.
GENERIC = {"desktop", "launcher", "windows", "installer", "client", "setup", "tools", "utils", "manager", "editor", "viewer", "player", "server"}


def folds(owners, products, n=4):
    """Splits software into n parts. Programs of one publisher stay together, and so does one product under several publishers."""
    parent = {}

    def top(x):
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x

    for owner, product in zip(owners, products):
        product = plain(product)
        if len(product) >= 4 and product not in GENERIC:
            parent[top("o" + plain(owner))] = top("p" + product)
    return np.array([(zlib.crc32(top("o" + plain(owner)).encode()) >> 8) % n for owner in owners])
