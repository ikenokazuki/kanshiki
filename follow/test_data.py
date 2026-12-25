import tempfile
import unittest
from collections import Counter
from pathlib import Path

import numpy as np

import data
import fake
import model

BUNDLED = (Path(__file__).parent.parent / "src/model.bin").read_bytes()


class Numbers(unittest.TestCase):
    def test_steps_keep_what_a_model_sees(self):
        r, x = np.random.default_rng(1), fake.numbers(500, 1)
        for column, edges in zip(data.COLUMNS, data.EDGES):  # on an edge, just beside it, and far outside
            on = r.choice(edges, 500)
            x[:, column] = np.choose(r.integers(0, 5, 500), [on, np.nextafter(on, np.float32(np.inf)), np.nextafter(on, np.float32(-np.inf)), on * 1000, -on - 1])
        again = data.to_numbers(data.to_steps(x))
        self.assertTrue((data.to_steps(again) == data.to_steps(x)).all())
        scores = model.score(BUNDLED, x)
        self.assertGreater(len(set(scores)), 400)
        self.assertTrue((model.score(BUNDLED, again) == scores).all())


class Files(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "2027-01-03.npz"

    def test_reads_what_was_stored(self):
        x = fake.numbers(20, 1)
        fake.save(self.path, x, day=np.arange(20), left_out=np.array([3, 3, 5]))
        file = data.load(self.path, "x", "day", "left_out")
        self.assertTrue((file["steps"] == data.to_steps(x)).all())
        self.assertEqual((file["left_out"].tolist(), file["day"].tolist()), ([3, 3, 5], list(range(20))))

    def test_refuses_numbers_that_cannot_be_right(self):
        x = fake.numbers(20, 1)
        def broken(change):
            y = x.copy()
            change(y)
            return y
        cases = {
            "shifted by one": np.roll(x, 1, axis=1), "shifted after the size": np.concatenate([x[:, :1], np.roll(x[:, 1:], 1, axis=1)], axis=1), "all zero": np.zeros_like(x),
            "not a number": broken(lambda y: y.__setitem__((3, 700), np.nan)), "infinite": broken(lambda y: y.__setitem__((3, 700), np.inf)),
            "too narrow": x[:, :-1], "a list": x[0], "other type": x.astype(np.float64),
        }
        for what, y in cases.items():
            with self.subTest(what):
                np.savez_compressed(self.path, format=1, x=y, size=x[:, 0].astype(np.int64), day=np.arange(20))
                self.assertRaises(data.Broken, data.load, self.path)

    def test_refuses_numbers_of_which_one_part_has_moved(self):
        # Such files look like programs. A model learned from them would be published, because the files to judge it by have moved, too.
        x = fake.numbers(20, 1)
        for part, (start, end) in {"text": (519, 696), "header": (696, 770), "sections": (770, 994), "imports": (994, 2276), "all but size and entropy": (2, data.LENGTH)}.items():
            for by in (1, -1):
                with self.subTest(part, by=by):
                    y = x.copy()
                    y[:, start:end] = np.roll(x[:, start:end], by, axis=1)
                    fake.save(self.path, y)
                    self.assertRaisesRegex(data.Broken, "not where they belong", data.load, self.path)

    def test_refuses_a_file_in_which_one_number_does_not_fit_the_others(self):
        x = fake.numbers(20, 1)
        size = x[:, 0].astype(np.int64)
        x[:, 991:993] = 0  # nothing after the last section. Then only the size itself can tell that it is wrong.
        for column, value in {0: 1, 1: 0, 519: 1, 521: 1, 753: 0, 991: 5, 994: 1, 995: 1, 1000: 7, 1300: 7}.items() | {(1, 8.01)}:
            with self.subTest(column=column, value=value):
                y = x.copy()
                y[7, column] = value
                np.savez(self.path, format=1, x=y, size=size)
                self.assertRaisesRegex(data.Broken, "not where they belong", data.load, self.path)

    def test_refuses_files_that_cannot_be_right(self):
        x = fake.numbers(20, 1)
        fake.save(self.path, x, day=np.arange(20))
        good = self.path.read_bytes()
        for what, content in {"cut": good[:len(good) // 2], "empty": b"", "a page": b"<!doctype html>", "changed": good[:5000] + bytes(100) + good[5100:]}.items():
            with self.subTest(what):
                self.path.write_bytes(content)
                self.assertRaises(data.Broken, data.load, self.path)
        for what, arrays in {
            "one day": dict(format=1, x=x, size=x[:, 0], day=20_000), "days in words": dict(format=1, x=x, size=x[:, 0], day=np.array(["2027-01-03"] * 20)),
            "a number of files left out": dict(format=1, x=x, size=x[:, 0], day=np.arange(20), left_out=3),
            "other format": dict(format=2, x=x, size=x[:, 0], day=np.arange(20)), "no format": dict(x=x, size=x[:, 0], day=np.arange(20)),
            "fewer days": dict(format=1, x=x, size=x[:, 0], day=np.arange(19)), "no sizes": dict(format=1, x=x, day=np.arange(20)),
            "objects": dict(format=1, x=x, size=x[:, 0], day=np.array([{}] * 20)),
        }.items():
            with self.subTest(what):
                np.savez_compressed(self.path, **arrays)
                self.assertRaises(data.Broken, data.load, self.path)

    def test_refuses_files_without_what_is_needed(self):
        fake.save(self.path, fake.numbers(20, 1), day=np.arange(20))
        data.load(self.path, "x", "day")
        self.assertRaisesRegex(data.Broken, "2027-01-03.npz: no left_out", data.load, self.path, "x", "day", "left_out")


class Store(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        steps = data.to_steps(fake.numbers(3, 1))
        np.savez(self.folder / "base.npz", format=1, steps=steps, malicious=np.array([True, False, True]), weight=np.ones(3), day=np.arange(3))
        np.savez(self.folder / "fixed.npz", format=1, steps=steps, first=.7)
        fake.save(self.folder / "popular.npz", fake.numbers(3, 1))
        self.learn, self.gate = (next(name for i in range(99) if data.group(name := f"publisher {i}") == group) for group in ("learn", "gate"))

    def add(self, file, *rows):
        """rows: publisher, product, hash, whether anybody can vouch for it"""
        owner, product, sha256, counts = (np.array(column) for column in zip(*rows))
        fake.save(self.folder / f"ordinary/{file}.npz", fake.numbers(len(rows), 2), day=np.arange(len(rows)), owner=owner, product=product, sha256=sha256, counts=counts)

    def test_software_a_model_knows_cannot_judge_it(self):
        self.add("a", (self.learn, "Good Tool", "1", True), (self.learn, "other", "2", False), (self.learn, "abc", "3", True))
        self.add("b", (self.gate, "good-tool", "4", True), (self.gate, "own tool", "5", True), (self.gate, "own tool", "6", False), (self.gate, "abc", "7", True), (self.learn, "other", "1", True))
        software = data.read(self.folder)["ordinary"]
        # 4 is known from another publisher, for 6 nobody can vouch, and the last one is the same file as the first. Three letters say nothing.
        self.assertEqual(software["sha256"].tolist(), ["1", "2", "3", "5", "7"])
        self.assertEqual(software["group"].tolist(), ["learn"] * 3 + ["gate"] * 2)
        self.assertEqual({len(a) for a in software.values()}, {5})

    def test_only_a_bad_day_of_malware_can_be_left_out(self):
        self.add("a", (self.learn, "a", "1", True))
        fake.save(self.folder / "malicious/1.npz", fake.numbers(4, 3), day=np.array([20_000, 20_001, 20_003, 20_002]), left_out=np.array([20_003, 20_001]))
        fake.save(self.folder / "malicious/2.npz", fake.numbers(0, 3), day=np.zeros(0, int), left_out=np.full(5, 20_004))  # a day of nothing but ordinary software
        (self.folder / "malicious/3.npz").write_bytes(b"nothing")
        fake.save(self.folder / "malicious/4.npz", fake.numbers(4, 3), left_out=np.zeros(0, int))
        fake.save(self.folder / "malicious/5.npz", fake.numbers(4, 3), day=np.full(4, 20_005))
        store = data.read(self.folder)
        self.assertEqual((store["malicious"]["day"].tolist(), store["left_out"].tolist()), ([20_000, 20_001, 20_003, 20_002], [20_003, 20_001] + [20_004] * 5))
        self.assertEqual([note[:17] for note in store["notes"]], ["left out: 3.npz: ", "left out: 4.npz: ", "left out: 5.npz: "])
        (self.folder / "ordinary/a.npz").write_bytes(b"nothing")
        self.assertRaises(data.Broken, data.read, self.folder)

    def test_a_store_without_malware(self):
        self.add("a", (self.learn, "a", "1", True))
        store = data.read(self.folder)
        self.assertEqual((len(store["malicious"]["steps"]), len(store["left_out"]), store["notes"]), (0, 0, []))


class Groups(unittest.TestCase):
    def test_a_publisher_is_always_in_the_same_group(self):
        for a, b in (("Foo, Inc.", "foo inc"), ("Mozilla", "MOZILLA"), ("J.R. Soft", "jrsoft")):
            self.assertEqual(data.group(a), data.group(b))

    def test_shares(self):
        n = Counter(data.group(f"publisher {i}") for i in range(20_000))
        for name, share in {"learn": .8, "gate": .16, "watch": .04}.items():
            self.assertAlmostEqual(n[name] / 20_000, share, delta=.01)

    def test_publishers_without_latin_letters_are_not_all_one(self):
        self.assertGreater(len({data.group(name) for name in ("株式会社あ", "株式会社い", "有限会社う", "合同会社え", "Ё", "é", "ü", "漢字", "かな", "カナ", "ひら", "がな")}), 1)

    def test_folds_keep_one_product_together_whoever_publishes_it(self):
        owner = ["a", "b", "c", "d", "A.", "e"] + [f"p{i}" for i in range(400)]
        product = ["Same Tool", "same-tool", "other", "installer", "another", "installer"] + [f"product {i}" for i in range(400)]
        fold = data.folds(owner, product)
        self.assertEqual(fold[0], fold[1])  # the same product
        self.assertEqual(fold[0], fold[4])  # the same publisher
        self.assertTrue(all(80 < n < 120 for n in Counter(fold[6:].tolist()).values()))
        # "installer" says nothing about a product
        pairs = [data.folds([f"x{i}", f"y{i}"], ["installer", "installer"]) for i in range(40)]
        self.assertTrue(any(a != b for a, b in pairs))


if __name__ == "__main__":
    unittest.main()
