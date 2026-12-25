import unittest

import numpy as np

import data
import fake
import learn
import model

DAY = learn.NEWER


def programs(n, seed, malicious=False, **others):
    return {"steps": data.to_steps(fake.numbers(n, seed, malicious)), "day": np.full(n, DAY - 100)} | others


def ordinary(n, seed, publishers=80):
    owner = np.array([f"publisher {i % publishers}" for i in range(n)])
    return programs(n, seed, owner=owner, product=np.array([f"product {i % publishers}" for i in range(n)]), counts=np.ones(n, bool)) | {"day": DAY - 300 + np.arange(n) % 600}


def base(n):
    a, b = programs(n, 1, True), programs(n, 2)
    return {"steps": np.concatenate([a["steps"], b["steps"]]), "day": np.r_[a["day"], b["day"] + 50], "malicious": np.arange(2 * n) < n, "weight": np.ones(2 * n)}


SMALL = dict(trees=20, copies=2, least=100)


class Learn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parts = base(1500), programs(500, 3, True), ordinary(1200, 4)
        cls.learned = learn.learn(*cls.parts, threads=2, **SMALL)

    def test_tells_malicious_from_ordinary(self):
        line = model.header(self.learned.file)["line"]
        found, alarms = (np.mean(model.score(self.learned.file, fake.numbers(1000, seed, malicious)) > line) for seed, malicious in ((5, True), (6, False)))
        self.assertGreater(found, .8)
        self.assertLess(alarms, .02)

    def test_ordinary_files_say_nothing_about_what_malware_it_knows(self):
        self.assertEqual(model.header(self.learned.file)["knowsUntil"], str(np.datetime64(DAY - 100, "D")))

    def test_the_library_gives_the_same_scores(self):
        x, header = fake.numbers(500, 7), model.header(self.learned.file)
        self.assertEqual(header["trees"], 40)
        # Each tree gives its answer in whole steps of the scale.
        difference = np.abs(model.score(self.learned.file, x) - self.learned.score(data.to_steps(x)))
        self.assertLess(difference.max(), header["trees"] * header["scale"] / 2 + 1e-9)
        self.assertGreater(np.std(self.learned.score(data.to_steps(x))), 100 * difference.max())

    def test_the_same_files_give_the_same_model(self):
        self.assertEqual(learn.learn(*self.parts, threads=3, **SMALL).file, self.learned.file)
        fewer = {name: a[:-1] for name, a in self.parts[1].items()}
        self.assertNotEqual(learn.learn(self.parts[0], fewer, self.parts[2], threads=3, **SMALL).file, self.learned.file)

    def test_the_line_comes_from_programs_the_model_had_not_seen(self):
        software = ordinary(1200, 4)
        software["steps"][::10] = data.to_steps(fake.numbers(120, 8, True))  # looks like malware, so a model only knows better if it has seen it
        learned = learn.learn(self.parts[0], self.parts[1], software, threads=3, **SMALL)
        self.assertGreater(np.median(learned.held_out[::10]), np.median(learned.score(software["steps"][::10])) + 1)
        self.assertGreater(model.header(learned.file)["line"], model.header(self.learned.file)["line"])
        # What nobody can vouch for is learned, but does not draw the line.
        software["counts"][::10] = False
        self.assertLess(model.header(learn.learn(self.parts[0], self.parts[1], software, threads=3, **SMALL).file)["line"], model.header(learned.file)["line"])

    def test_new_files_weigh_half_as_much_as_those_in_the_base(self):
        weights = learn.weights(self.parts[0] | {"weight": np.r_[np.full(1500, .3), np.ones(1500)]}, 500, 1200)
        self.assertEqual(len(weights), 3000 + 500 + 1200)
        self.assertAlmostEqual(weights[3000:3500].sum(), .3 * 1500 / 2)
        self.assertEqual(set(weights[3500:]), {15})
        self.assertEqual(len(learn.weights(self.parts[0], 0, 5)), 3005)


class Line(unittest.TestCase):
    def test_the_stricter_of_older_and_newer_software(self):
        older, newer = np.arange(1000.), np.arange(1000.) + .5
        scores, days = np.r_[older, newer], np.r_[np.full(1000, DAY), np.full(1000, DAY + 1)]
        self.assertEqual(learn.line(scores, days), 993.5)
        self.assertEqual(np.sum(newer > learn.line(scores, days)), 6)
        self.assertEqual(learn.line(np.r_[older, newer - 100], days), 993)

    def test_too_few_programs_say_nothing(self):
        scores = np.r_[np.arange(1000.), np.full(499, 5000.)]
        self.assertEqual(learn.line(scores, np.r_[np.full(1000, DAY), np.full(499, DAY + 1)]), 993)
        self.assertRaises(ValueError, learn.line, np.arange(499.), np.full(499, DAY))


class Knows(unittest.TestCase):
    def test_the_day_of_the_500th_newest(self):
        days = np.r_[np.full(499, 20_700), np.arange(20_000, 20_600)]
        self.assertEqual(learn.knows_until(days), str(np.datetime64(20_599, "D")))
        self.assertEqual(learn.knows_until(np.r_[days, 20_700]), str(np.datetime64(20_700, "D")))


if __name__ == "__main__":
    unittest.main()
