"""Learns a model: decision trees that tell malicious files from ordinary software, and the line above which a program is reported."""
from dataclasses import dataclass

import lightgbm as lgb
import numpy as np

import data
import model

TREES, COPIES, FOLDS = 300, 3, 4  # The copies differ only by chance. Their average misses less than each of them.
PARAMETERS = {
    "objective": "binary", "learning_rate": .1, "num_leaves": 64, "min_data_in_leaf": 50, "lambda_l2": 1, "feature_fraction": .3, "bagging_fraction": .5, "bagging_freq": 5,
    "max_bin": 255, "min_data_in_bin": 1, "bin_construct_sample_cnt": 20_000, "force_col_wise": True, "deterministic": True, "verbose": -1,
}
ORDINARY = 15  # What an ordinary program weighs. One of the base weighs 1.
SHARE = .5  # The new malicious files together weigh this much of the malicious files in the base (README.md says why).
ALARMS = .006  # The share of ordinary programs above the line.
NEWER = int(np.datetime64("2024-12-14", "D").astype(int))  # Software from after this day counts as newer: the base has no malicious files from then.
LEAST = 500  # Fewer programs than this cannot tell where the line is.


@dataclass
class Learned:
    file: bytes
    models: list
    held_out: np.ndarray  # scores of the ordinary software, each from models that had not seen its publisher

    def score(self, steps):
        return average(self.models, steps)


def average(models, steps):
    return np.mean([m.predict(steps, raw_score=True) for m in models], axis=0)


def learn(base, malicious, ordinary, threads=0, trees=TREES, copies=COPIES, least=LEAST):
    steps = np.concatenate([base["steps"], malicious["steps"], ordinary["steps"]])
    label = np.r_[base["malicious"], np.ones(len(malicious["steps"])), np.zeros(len(ordinary["steps"]))]
    weight = weights(base, len(malicious["steps"]), len(ordinary["steps"]))

    def fit(rows):
        part = lgb.Dataset(steps[rows], label[rows], weight=weight[rows], params=PARAMETERS)
        return [lgb.train({**PARAMETERS, "seed": seed, "num_threads": threads}, part, trees) for seed in range(1, copies + 1)]

    fold = data.folds(ordinary["owner"], ordinary["product"], FOLDS)
    where = np.r_[np.full(len(steps) - len(fold), -1), fold]
    held_out = np.empty(len(fold))
    for k in range(FOLDS):
        held_out[fold == k] = average(fit(where != k), ordinary["steps"][fold == k])
    models, counts = fit(slice(None)), ordinary["counts"]
    days = np.r_[base["day"][base["malicious"]], malicious["day"]]
    return Learned(model.pack(models, line(held_out[counts], ordinary["day"][counts], least), knows_until(days)), models, held_out)


def weights(base, malicious, ordinary):
    new = SHARE * base["weight"][base["malicious"]].sum() / max(malicious, 1)
    return np.r_[base["weight"], np.full(malicious, new), np.full(ordinary, float(ORDINARY))]


def line(scores, days, least=LEAST):
    """The score that the given share of ordinary programs exceeds. Older and newer software get the same protection, so the stricter one counts."""
    parts = [np.sort(part)[::-1] for part in (scores[days <= NEWER], scores[days > NEWER]) if len(part) >= least]
    if not parts:
        raise ValueError("too few ordinary programs to draw the line")
    return max(float(part[int(ALARMS * len(part))]) for part in parts)


def knows_until(days):
    """The day of the 500th newest malicious file. The newest alone would say little: a single file could make an old model look new."""
    return str(np.datetime64(int(np.sort(days)[-500]), "D"))
