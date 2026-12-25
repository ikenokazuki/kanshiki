import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

import data
import fake
import learn
import model
import week

UNTIL = np.datetime64("2027-01-03", "D")
TODAY = int(UNTIL.astype(int))
SMALL = dict(threads=3, trees=20, copies=1, least_ordinary=100)


def ordinary(path, n, seed, day, publishers=300):
    owner = np.array([f"publisher {i % publishers}" for i in range(n)])
    # Whether so few programs pass must not depend on luck. So those that models are judged by are nothing like malware.
    judging = np.array([data.group(name) != "learn" for name in owner])
    x = np.where(judging[:, None], fake.numbers(n, seed, share=0), fake.numbers(n, seed + 1000))
    fake.save(path, x, day=np.full(n, day), owner=owner, product=np.array([f"product {i % publishers}" for i in range(n)]), sha256=np.array([f"{seed}-{i}" for i in range(n)]), counts=np.ones(n, bool))


def malicious(folder, day, n, seed, harmless=0, left_out=0):
    """One day's files. Some of them are in truth ordinary."""
    x = np.concatenate([fake.numbers(n - harmless, seed, True, share=1), fake.numbers(harmless, seed + 5000, share=0)])
    fake.save(folder / f"malicious/{np.datetime64(day, 'D')}.npz", x, day=np.full(n, day), left_out=left_out)


class Week(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        a, b = fake.numbers(800, 1, True), fake.numbers(800, 2)
        np.savez_compressed(cls.folder / "base.npz", format=1, steps=data.to_steps(np.concatenate([a, b])), day=np.full(1600, learn.NEWER - 50), malicious=np.arange(1600) < 800, weight=np.ones(1600))
        np.savez_compressed(cls.folder / "fixed.npz", format=1, steps=data.to_steps(fake.numbers(300, 3, True, share=1)), first=1)
        fake.save(cls.folder / "popular.npz", fake.numbers(200, 4, share=0), name=np.array([f"popular {i}" for i in range(200)]))
        ordinary(cls.folder / "ordinary/older.npz", 1200, 5, learn.NEWER - 100)
        ordinary(cls.folder / "ordinary/newer.npz", 1200, 6, learn.NEWER + 100)
        for week_ in range(5):
            malicious(cls.folder, TODAY - 7 * week_, 60, 10 + week_, harmless=3)
            malicious(cls.folder, TODAY - 7 * week_ - 6, 60, 20 + week_, harmless=3)
        store = data.read(cls.folder)
        nothing = {"steps": store["base"]["steps"][:0], "day": store["base"]["day"][:0]}
        cls.current = learn.learn(store["base"], nothing, week.of(store["ordinary"], "learn"), threads=3, trees=20, copies=1, least=100).file

    def run_week(self, **options):
        return week.run(self.folder, self.current, TODAY, **{"least": 100} | SMALL | options)

    def extra(self, name):
        path = self.folder / name
        self.addCleanup(path.write_bytes, path.read_bytes()) if path.exists() else self.addCleanup(path.unlink)
        return path

    def test_from_the_store_to_a_model(self):
        result = self.run_week()
        self.assertEqual((result["published"], result["reasons"]), (True, []), result)
        self.assertEqual(result["learned_from"]["malicious"], 480 - 24)  # four weeks, without what looked harmless. The fifth is for judging.
        self.assertEqual(result["weeks"][0] | {"harmless": 0}, {"files": 120, "ordinary": 0, "harmless": 0, "alike": 0, "kept": 120})
        self.assertEqual(model.header(result["model"])["knowsUntil"], str(np.datetime64(learn.NEWER - 50, "D")))  # 456 new files are not yet 500
        self.assertIn("reported of", result["watch"]["older software"])

    def test_stops_when_there_is_too_little_to_learn_from(self):
        result = self.run_week(least=457)
        self.assertEqual((result["published"], result["model"]), (False, None))
        self.assertEqual(result["reasons"], ["456 new malicious files are too few to learn from (457 are needed)"])

    def test_stops_when_there_is_too_little_to_judge_with(self):
        for day in (TODAY, TODAY - 6):
            self.extra(f"malicious/{np.datetime64(day, 'D')}.npz").unlink()
        malicious(self.folder, TODAY, 99, 30)
        result = self.run_week()
        self.assertEqual((result["published"], result["reasons"]), (False, ["99 malicious files of this week are too few to judge with (100 are needed)"]))

    def test_does_not_use_a_week_that_looks_wrong(self):
        self.extra(f"malicious/{UNTIL - 14}.npz").unlink()
        malicious(self.folder, TODAY - 14, 60, 12, harmless=36)
        result = self.run_week()
        self.assertEqual((result["learned_from"]["malicious"], result["weeks"][2]["kept"], result["weeks"][2]["harmless"]), (342, 0, 39))

    def test_a_damaged_file_is_left_out_and_reported(self):
        path = self.extra(f"malicious/{UNTIL - 14}.npz")
        path.write_bytes(path.read_bytes()[:9000])
        result = self.run_week()
        self.assertEqual((result["published"], result["learned_from"]["malicious"]), (True, 399))
        self.assertIn(f"{UNTIL - 14}.npz", result["notes"][0])

    def test_a_worse_model_is_not_published(self):
        self.extra("popular.npz")
        x = fake.numbers(200, 4, share=0)
        x[0] = fake.numbers(1, 9, True, share=1)[0]
        fake.save(self.folder / "popular.npz", x, name=np.array([f"popular {i}" for i in range(200)]))
        result = self.run_week()
        self.assertEqual((result["published"], result["model"], len(result["reasons"])), (False, None, 1))
        self.assertIn("popular software: 0.50% reported of 200", result["reasons"][0])

    def test_as_a_command(self):
        out = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (out / "current.bin").write_bytes(self.current)
        command = [sys.executable, Path(__file__).with_name("week.py"), self.folder, out / "current.bin", str(UNTIL), out / "new"]
        done = subprocess.run([*command, "--least", "9999"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([path.name for path in (out / "new").iterdir()], ["result.json"])
        self.assertFalse(json.loads((out / "new/result.json").read_text())["published"])
        self.assertIn("too few to learn from", done.stdout)
        self.assertNotIn("publisher", done.stdout)


if __name__ == "__main__":
    unittest.main()
