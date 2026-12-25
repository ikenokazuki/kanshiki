"""Decides which of the malicious files of one week are fit to learn from. Those who collect them make mistakes, and some send the same thing a thousand times."""
from collections import Counter

import numpy as np

HARMLESS = -2  # The model in use finds files below this score clearly harmless.
ALIKE = 20  # How many of one family (data.family) are enough.
MOST = .3  # With more harmless files than this, something is wrong with where they come from.


def clean(families, scores, ordinary=0, judging=False):
    """Returns which files to keep, and how many were left out and why.

    scores: from the model in use. ordinary: how many files were left out before, because they are known as ordinary software.
    judging: for the files on which a new model is compared with the one in use. Those keep what that one finds harmless."""
    harmless = scores < HARMLESS
    usable = ordinary + harmless.sum() <= MOST * (ordinary + len(scores))
    keep, alike, seen = np.zeros(len(scores), bool), 0, Counter()
    for i, family in enumerate(families.tolist()):
        if harmless[i] and not judging:
            continue
        seen[family] += 1
        keep[i] = usable and seen[family] <= ALIKE
        alike += seen[family] > ALIKE
    return keep, {"files": len(scores), "ordinary": ordinary, "harmless": int(harmless.sum()), "alike": alike, "kept": int(keep.sum())}
