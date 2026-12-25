"""Decides whether a new model may take the place of the one in use. The conditions are not to be relaxed because of a result."""
import gzip
import subprocess
from pathlib import Path

import numpy as np

import data
import model

FEWEST = 100  # programs of each kind to judge by. A share of fewer says nothing.
LARGEST = 380_000  # bytes, compressed. The code takes the other 20 KB of what README.md promises.


def judge(learned, current, sets, popular, first):
    """sets: the steps of the programs to judge by. popular: well-known programs, with their numbers straight from the calculation. first: see decide().

    Returns the conditions, and which programs of each set the new model reports."""
    new, head = flagged(learned.file, sets, popular["x"]), model.header(learned.file)
    difference = np.abs(model.score(learned.file, popular["x"]) - learned.score(popular["steps"])).max()
    seconds = float(subprocess.run(["bun", Path(__file__).with_name("speed.ts"), "/dev/stdin"], input=learned.file, check=True, capture_output=True).stdout)
    return decide(new, flagged(current, sets, popular["x"]), first, len(gzip.compress(learned.file, 9)), seconds, difference, rounding=head["trees"] * head["scale"] / 2 + 1e-9), new


def flagged(file, sets, popular):
    """Which programs of each set the model reports."""
    x = np.concatenate([data.to_numbers(np.concatenate(list(sets.values()))), popular])
    parts = np.split(model.score(file, x) > model.header(file)["line"], np.cumsum([len(steps) for steps in sets.values()]))
    return dict(zip([*sets, "popular software"], parts))


def decide(new, current, first, size, seconds, difference, rounding):
    """new, current: which programs each model reports. first: the share of the malware of 2024 that the very first model found.

    Returns for each condition whether it is met, and what was seen."""
    def share(flags):
        return f"{100 * np.mean(flags):.2f}%" if len(flags) else "nothing"

    def number(flags):
        return f"{len(flags)}" if len(flags) >= FEWEST else f"{len(flags)}, which are too few"

    checks = {}
    for name in ("older software", "newer software"):
        n, alarms, before = len(new[name]), int(new[name].sum()), int(current[name].sum())
        checks[name] = n >= FEWEST and 100 * alarms <= n and 1000 * alarms <= 1000 * before + 5 * n, f"{share(new[name])} reported of {number(new[name])}, {share(current[name])} by the model in use"
    popular, week, old = new["popular software"], new["this week's malware"], new["malware of 2024"]
    checks["popular software"] = len(popular) >= FEWEST and not popular.any(), f"{share(popular)} reported of {number(popular)}"
    before = current["this week's malware"]
    checks["this week's malware"] = len(week) >= FEWEST and int(week.sum()) >= int(before.sum()), f"{share(week)} found of {number(week)}, {share(before)} by the model in use"
    # Compared with the very first model: compared with the last one, a small loss every week would never be noticed.
    checks["malware of 2024"] = len(old) >= FEWEST and np.mean(old) >= first - .05 - 1e-9, f"{share(old)} found of {number(old)}, {100 * first:.2f}% by the first model"
    checks["size"] = size <= LARGEST, f"{size / 1000:.0f} KB"
    checks["speed"] = seconds <= 1, f"{seconds:.2f} seconds for a program of 10 MB"
    checks["same calculation"] = difference <= rounding, f"scores differ by up to {difference:.1g}, and rounding explains {rounding:.1g}"
    return {name: (bool(passed), text) for name, (passed, text) in checks.items()}
