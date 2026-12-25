import unittest

import numpy as np

from clean import clean


def week(n, harmless=0, alike=0):
    """n files that the model in use finds malicious, except the first ones. The last ones are of one family."""
    scores, families = np.full(n, 3.), np.arange(n, dtype=np.uint64)
    scores[:harmless] = -2.5
    families[n - alike:] = 7_000_000
    return families, scores


class Clean(unittest.TestCase):
    def test_leaves_out_what_the_model_in_use_finds_harmless(self):
        keep, count = clean(np.arange(4, dtype=np.uint64), np.array([-2.01, -2, 0, 9.]))
        self.assertEqual(keep.tolist(), [False, True, True, True])
        self.assertEqual(count, {"files": 4, "ordinary": 0, "harmless": 1, "alike": 0, "kept": 3})

    def test_keeps_it_where_models_are_compared(self):
        # Otherwise only what the model in use misses would be gone, and it would look better than it is.
        keep, count = clean(*week(100, harmless=30), judging=True)
        self.assertTrue(keep.all())
        self.assertEqual((count["harmless"], count["kept"]), (30, 100))

    def test_leaves_out_all_but_twenty_that_are_alike(self):
        for judging in (False, True):
            keep, count = clean(*week(100, alike=50), judging=judging)
            self.assertEqual((keep.sum(), keep[:50].all(), count["alike"]), (70, True, 30))
        scores = np.r_[np.full(10, -5.), np.full(30, 5.)]  # those that are gone anyway do not use up the twenty
        self.assertEqual(clean(np.zeros(40, np.uint64), scores)[0].sum(), 20)

    def test_a_week_with_too_many_harmless_files_is_not_used(self):
        for judging in (False, True):
            self.assertEqual(clean(*week(1000, harmless=300), judging=judging)[1]["kept"], 1000 if judging else 700)
            keep, count = clean(*week(1000, harmless=301), judging=judging)
            self.assertEqual((keep.any(), count["kept"], count["harmless"]), (False, 0, 301))
        # Files that were known as ordinary software count too, even though they never got here.
        self.assertEqual(clean(*week(900, harmless=200), ordinary=100)[1]["kept"], 700)
        self.assertEqual(clean(*week(900, harmless=201), ordinary=100)[1]["kept"], 0)
        # Being alike is no sign of being harmless.
        self.assertEqual(clean(*week(1000, alike=990))[1]["kept"], 30)

    def test_a_week_without_files(self):
        self.assertEqual(clean(np.zeros(0, np.uint64), np.zeros(0))[1], {"files": 0, "ordinary": 0, "harmless": 0, "alike": 0, "kept": 0})


if __name__ == "__main__":
    unittest.main()
