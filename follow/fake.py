"""Made-up programs for the tests: numbers without any program behind them."""
import numpy as np

import data

SIGNS = data.COLUMNS[[60, 200, 330, 470, 610]]  # what the made-up malware has in common


def numbers(n, seed, malicious=False, share=.8):
    """A malicious one carries each of the signs with this probability, an ordinary one with a tenth of it."""
    r = np.random.default_rng(seed)
    x = np.zeros((n, data.LENGTH), np.float32)
    for column, edges in zip(data.COLUMNS, data.EDGES):
        x[:, column] = r.choice(edges, n)
    for column, edges in zip(data.COLUMNS, data.EDGES):
        if column in SIGNS:
            x[:, column] = np.where(r.random(n) < (share if malicious else share / 10), edges[-1] + 1, edges[0])
    x[:, 0] = r.integers(5_000, 20_000_000, n)
    x[:, 1] = r.uniform(3, 7.9, n)
    # As in data.py: some numbers of a program follow from others.
    x[:, 519], x[:, 520] = r.integers(1, 5000, n), r.integers(5, 40, n)
    x[:, 521] = x[:, 519] * x[:, 520]
    x[:, 753] = 0x5A4D
    x[:, 991] = r.integers(1, 5000, n)
    x[:, 992] = x[:, 991] / x[:, 0]
    x[:, 996:2276] = np.round(x[:, 996:2276])
    x[:, 994], x[:, 995] = x[:, 1252:2276].sum(1), x[:, 996:1252].sum(1)
    return x


def save(path, x, **others):
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(path, format=1, x=x, size=x[:, 0].astype(np.int64), **others)
