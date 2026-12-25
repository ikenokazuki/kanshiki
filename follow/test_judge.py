import unittest

import numpy as np

from judge import decide


def some(n, of):
    return np.arange(of) < n


# Everything exactly at its limit.
CURRENT = {"older software": some(12, 2000), "newer software": some(5, 1000), "popular software": some(3, 200), "this week's malware": some(60, 100), "malware of 2024": some(1000, 5000)}
NEW = {"older software": some(20, 2000), "newer software": some(10, 1000), "popular software": some(0, 200), "this week's malware": some(60, 100), "malware of 2024": some(3440, 5000)}
REST = {"first": .738, "size": 380_000, "seconds": 1, "difference": .01, "rounding": .01}


class Decide(unittest.TestCase):
    def failed(self, new={}, current={}, **rest):
        return [name for name, (passed, _) in decide(NEW | new, CURRENT | current, **REST | rest).items() if not passed]

    def test_everything_at_its_limit_passes(self):
        self.assertEqual(self.failed(), [])
        self.assertEqual(len(decide(NEW, CURRENT, **REST)), 8)

    def test_every_condition_can_stop_a_model_alone(self):
        self.assertEqual(self.failed({"older software": some(21, 2000)}, {"older software": some(20, 2000)}), ["older software"])
        self.assertEqual(self.failed({"newer software": some(11, 1000)}, {"newer software": some(10, 1000)}), ["newer software"])
        # Still under 1%, but more than half a point worse than the model in use.
        self.assertEqual(self.failed(current={"older software": some(9, 2000)}), ["older software"])
        self.assertEqual(self.failed(current={"newer software": some(4, 1000)}), ["newer software"])
        self.assertEqual(self.failed({"popular software": some(1, 200)}), ["popular software"])
        self.assertEqual(self.failed(current={"this week's malware": some(61, 100)}), ["this week's malware"])
        self.assertEqual(self.failed({"malware of 2024": some(3439, 5000)}), ["malware of 2024"])
        self.assertEqual(self.failed(size=380_001), ["size"])
        self.assertEqual(self.failed(seconds=1.01), ["speed"])
        self.assertEqual(self.failed(difference=.02), ["same calculation"])

    def test_nothing_to_judge_with_is_not_a_pass(self):
        for name in NEW:
            best = 0 if "software" in name else 100
            for few in (0, 1, 99):
                self.assertEqual(self.failed({name: some(best, few)}, {name: some(0, few)}), [name])
            self.assertEqual(self.failed({name: some(best, 100)}, {name: some(0, 100)}), [])
        self.assertEqual(self.failed(difference=float("nan")), ["same calculation"])

    def test_says_what_it_saw(self):
        checks = decide(NEW, CURRENT, **REST)
        self.assertEqual(checks["older software"][1], "1.00% reported of 2000, 0.60% by the model in use")
        self.assertEqual(checks["malware of 2024"][1], "68.80% found of 5000, 73.80% by the first model")


if __name__ == "__main__":
    unittest.main()
