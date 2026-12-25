import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import numpy as np

import data
import fake
import judge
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
    fake.save(folder / f"malicious/{np.datetime64(day, 'D')}.npz", x, day=np.full(n, day), left_out=np.full(left_out, day))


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
        malicious(self.folder, TODAY, 100, 30)
        self.assertEqual(self.run_week(least=9999)["reasons"], ["456 new malicious files are too few to learn from (9999 are needed)"])

    def test_does_not_use_a_week_that_looks_wrong(self):
        self.extra(f"malicious/{UNTIL - 14}.npz").unlink()
        malicious(self.folder, TODAY - 14, 60, 12, harmless=36)
        result = self.run_week()
        self.assertEqual((result["learned_from"]["malicious"], result["weeks"][2]["kept"], result["weeks"][2]["harmless"]), (342, 0, 39))

    def test_a_day_of_nothing_but_ordinary_software_counts(self):
        self.extra(f"malicious/{UNTIL - 15}.npz")
        for left_out, kept in ((42, 114), (43, 0)):  # With the 6 that look harmless, that is 48 of 162 files, and 49 of 163. The limit is 30%.
            malicious(self.folder, TODAY - 15, 0, 40, left_out=left_out)
            weeks = self.run_week(least=9999)["weeks"]
            self.assertEqual(weeks[2], {"files": 120, "ordinary": left_out, "harmless": 6, "alike": 0, "kept": kept})
            self.assertEqual({count["ordinary"] for count in weeks[:2] + weeks[3:]}, {0})

    def test_who_is_learned_from_and_who_judges(self):
        self.extra(f"malicious/{UNTIL + 1}.npz")
        malicious(self.folder, TODAY + 1, 60, 41)  # not yet there on the last day of the week
        store, groups = data.read(self.folder), {}
        for path in ("older", "newer"):
            file = data.load(self.folder / f"ordinary/{path}.npz")
            for steps, owner in zip(file["steps"], file["owner"]):
                groups.setdefault((data.group(owner), path), []).append(steps)
        days, harmless = store["malicious"]["day"], model.score(self.current, data.to_numbers(store["malicious"]["steps"])) < -2
        new = learn.Learned(b"new", [], np.zeros(0))
        with mock.patch.object(learn, "learn", return_value=new) as learns, mock.patch.object(judge, "judge", return_value=({}, {})) as judges:
            result = self.run_week(weeks=2, least=228)  # exactly as many as there are
        base, learned, software = learns.call_args.args
        self.assertTrue((base["steps"] == store["base"]["steps"]).all())
        recent = (days < TODAY - 6) & (days > TODAY - 21)  # weeks 1 and 2. Week 0 judges.
        self.assertEqual((recent.sum(), harmless[recent].sum()), (240, 12))
        self.assertTrue((learned["steps"] == store["malicious"]["steps"][recent & ~harmless]).all())
        self.assertEqual(set(learned["day"].tolist()), {TODAY - 7, TODAY - 13, TODAY - 14, TODAY - 20})
        self.assertTrue((np.sort(software["steps"], axis=0) == np.sort(groups["learn", "older"] + groups["learn", "newer"], axis=0)).all())
        judged, current, sets, popular, first = judges.call_args.args
        self.assertIs(judged, new)
        self.assertEqual((current, first), (self.current, 1))
        self.assertTrue((popular["x"] == store["popular"]["x"]).all())
        expected = {
            "this week's malware": store["malicious"]["steps"][(days > TODAY - 7) & (days <= TODAY)], "malware of 2024": store["fixed"]["steps"],
            "older software": groups["gate", "older"], "newer software": groups["gate", "newer"], "watch: older software": groups["watch", "older"], "watch: newer software": groups["watch", "newer"],
        }
        self.assertEqual(set(sets), set(expected))
        for name, steps in expected.items():
            with self.subTest(name):
                self.assertTrue(np.array_equal(np.sort(sets[name], axis=0), np.sort(np.array(steps), axis=0)))
        self.assertEqual((result["published"], result["model"]), (True, b"new"))

    def test_judges_the_new_model_beside_the_one_in_use(self):
        def with_line(line):
            length, = struct.unpack_from("<I", self.current)
            text = json.dumps(model.header(self.current) | {"line": line}).encode()
            text += b" " * (-len(text) % 4)
            return struct.pack("<I", len(text)) + text + self.current[4 + length:]
        store = data.read(self.folder)
        malware, gate = store["malicious"], week.of(store["ordinary"], "gate")
        sets = {"this week's malware": malware["steps"][malware["day"] > TODAY - 7], "malware of 2024": store["fixed"]["steps"], "older software": gate["steps"][:100], "newer software": gate["steps"][-100:]}
        blind, alarmed = with_line(99), with_line(-99)
        first = float(np.mean(model.score(self.current, data.to_numbers(store["fixed"]["steps"])) > model.header(self.current)["line"]))
        self.assertGreater(first, .5)
        def failed(new, current, wrong=0):
            learned = SimpleNamespace(file=new, score=lambda steps: model.score(self.current, data.to_numbers(steps)) + wrong)
            return [name for name, (passed, _) in judge.judge(learned, current, sets, store["popular"], first)[0].items() if not passed]
        self.assertEqual(failed(self.current, blind), [])
        self.assertEqual(failed(blind, blind), ["malware of 2024"])
        self.assertEqual(failed(blind, self.current), ["this week's malware", "malware of 2024"])
        self.assertEqual(failed(alarmed, blind), ["older software", "newer software", "popular software"])
        self.assertEqual(failed(self.current, alarmed), ["this week's malware"])  # which also finds what looks harmless
        self.assertEqual(failed(self.current, blind, wrong=.1), ["same calculation"])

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
        # What an earlier week left there could be taken for this week's.
        again = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(again.returncode, 0)
        self.assertIn("exists", again.stderr)
        self.assertEqual((out / "new/result.json").read_text(), done.stdout[:-1])


if __name__ == "__main__":
    unittest.main()
