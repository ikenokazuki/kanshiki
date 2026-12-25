"""Needs Podman."""
import base64
import json
import os
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

import box
import data
import fake

ROOT = Path(__file__).parent.parent
FILES = """
import { deflateRawSync } from "node:zlib";
import { ascii, buildPe, concat, EXAMPLES, noise, ORDINARY } from "./tests/helpers/pe.ts";
import { buildZip } from "./tests/helpers/zip.ts";
const program = (size, shape = ORDINARY) => buildPe({ ...shape, overlay: noise(size) }), files = { ...EXAMPLES };
files.archive = buildZip([
  { name: "app/small.exe", data: program(1000) }, { name: "app/Large.EXE", data: program(9000) }, { name: "app/a.dll", data: program(5000, { dll: true }) }, { name: "app/b.dll", data: program(100, { dll: true }) },
  { name: "readme.txt", data: noise(50_000) }, { name: "app/", method: 0 }]);
files.large = program(9000);
files.library = program(5000, { dll: true });
files.nothing = buildZip([{ name: "readme.txt", data: ascii("hello") }, { name: "not a program.exe", data: ascii("hello") }]);
files.liar = buildZip([{ name: "a.exe", data: program(9000), claims: { size: 100 } }]);
files.locked = buildZip([{ name: "a.exe", data: program(9000), flags: 1 }]);
files.cut = files.archive.slice(0, 1000);
files.behind = concat(ascii("something else"), files.archive);
const sized = (size) => buildPe({ ...ORDINARY, overlay: new Uint8Array(size - buildPe({ ...ORDINARY, overlay: new Uint8Array() }).length) });
files.huge = buildZip([{ name: "over.exe", data: sized((30 << 20) + 1) }, { name: "at.exe", data: sized(30 << 20) }, { name: "small.exe", data: program(1000) }]);
files.text = ascii("MZ is how this text begins, and it goes on for more than sixty-four bytes.");
files.empty = new Uint8Array();
console.log(JSON.stringify(Object.fromEntries(Object.entries(files).map(([name, b]) => [name, Buffer.from(b).toString("base64")]))));
"""


class Numbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        made = subprocess.run(["bun", "-e", FILES], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        cls.files = {name: base64.b64decode(content) for name, content in json.loads(made).items()}
        cls.found = {name: box.programs(content) for name, content in cls.files.items()}

    def test_the_numbers_are_those_that_the_model_was_measured_with(self):
        for name, expected in json.loads((ROOT / "tests/fixtures/features.json").read_text()).items():
            with self.subTest(name):
                program, = self.found[name]
                numbers = np.zeros(data.LENGTH, np.float32)
                for i, value in expected["features"].items():
                    numbers[int(i)] = value
                self.assertEqual(program.size, len(self.files[name]))
                self.assertTrue(np.array_equal(program.numbers[numbers != 0], numbers[numbers != 0]))

    def test_takes_the_largest_program_and_the_largest_library_of_an_archive(self):
        self.assertEqual([program.name for program in self.found["archive"]], ["app/Large.EXE", "app/a.dll"])
        for inside, alone in zip(self.found["archive"], ("large", "library")):
            program, = self.found[alone]
            self.assertEqual((inside.sha256, inside.size), (program.sha256, program.size))
            self.assertTrue(np.array_equal(inside.numbers, program.numbers))

    def test_no_larger_ones_than_the_library_judges(self):
        self.assertEqual([(program.name, program.size) for program in self.found["huge"]], [("at.exe", box.LARGEST)])

    def test_what_holds_no_program(self):
        for name in ("nothing", "liar", "locked", "cut", "behind", "text", "empty"):
            with self.subTest(name):
                self.assertEqual(self.found[name], [])


class Container(unittest.TestCase):
    def test_nothing_in_it_reaches_the_network_a_disk_or_our_secrets(self):
        probe = """
        const { readFileSync: read, readdirSync: list } = require("node:fs"), text = (path) => read(path, "utf8").trim(), status = Object.fromEntries(text("/proc/self/status").split("\\n").map((l) => l.split(":\\t")));
        const tried = { network: () => fetch("http://1.1.1.1", { signal: AbortSignal.timeout(3000) }), name: () => require("node:dns/promises").lookup("example.com"), root: () => Bun.write("/x", "x"), tmp: () => Bun.write("/tmp/x", "x"), code: () => Bun.write("/w/src/x", "x") };
        const done = {}; for (const [name, run] of Object.entries(tried)) done[name] = await run().then(() => true, () => false);
        const mounts = text("/proc/mounts").split("\\n").filter((m) => m.includes(" /w/"));
        console.error("an error, with the name of a file");
        console.log(JSON.stringify({ ...done, devices: list("/sys/class/net"), writable: mounts.filter((m) => !/ ro,/.test(m)).length, mounts: mounts.length, secrets: JSON.stringify(process.env).includes("secret"),
          user: process.getuid(), rights: [status.CapEff, status.CapBnd].map(Number), more: status.NoNewPrivs, core: /core file size +(\\S+) +(\\S+)/.exec(text("/proc/self/limits")).slice(1),
          limits: ["memory.max", "memory.swap.max", "pids.max"].map((name) => text(`/sys/fs/cgroup/${name}`)) }));"""
        with mock.patch.dict("os.environ", {"GH_TOKEN": "secret", "HTTPS_PROXY": "http://user:secret@example.com", "http_proxy": "http://user:secret@example.com"}):
            done = subprocess.run([*box.CONTAINER, "bun", "-e", probe], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(done.stdout), {
            "network": False, "name": False, "root": False, "tmp": False, "code": False, "devices": ["lo"], "writable": 0, "mounts": 2, "secrets": False,
            "user": 65534, "rights": [0, 0], "more": "1", "core": ["0", "0"], "limits": [str(1 << 30), "0", "100"],
        })
        self.assertEqual(done.stderr, "")

    def test_what_it_writes_is_not_kept(self):
        made = subprocess.run(["podman", "create", *box.CONTAINER[2:]], capture_output=True, text=True, check=True).stdout.strip()
        self.addCleanup(subprocess.run, ["podman", "rm", made], capture_output=True, check=True)
        log = subprocess.run(["podman", "inspect", "--format", "{{.HostConfig.LogConfig.Type}}", made], capture_output=True, text=True, check=True).stdout
        self.assertEqual(log, "none\n")

    def test_a_file_that_keeps_it_busy(self):
        at, name = box.CONTAINER.index("--timeout") + 1, f"file-scan-test-{os.getpid()}"
        hasty = [*box.CONTAINER[:at], "2", "--name", name, *box.CONTAINER[at + 1:]]
        with mock.patch.object(box, "COMMAND", [*hasty, "bun", "-e", "setInterval(() => {}, 1000)"]):
            start = time.monotonic()
            self.assertIsNone(box.programs(bytes(1 << 20)))
        self.assertLess(time.monotonic() - start, 15)
        self.assertEqual(subprocess.run(["podman", "ps", "-aq", "--filter", f"name={name}"], capture_output=True, text=True, check=True).stdout, "")

    def answer(self, code):
        with mock.patch.object(box, "COMMAND", ["bun", "-e", code]):
            return box.programs(b"file")

    def say(self, text):
        return self.answer(f"await Bun.write(Bun.stdout, {json.dumps(text)})")

    def test_does_not_believe_everything(self):
        # What comes out was made of files from strangers.
        numbers = fake.numbers(1, 1)
        def text(x):
            return base64.b64encode(x.astype("<f4").tobytes()).decode()
        moved, strange, large = numbers.copy(), numbers.copy(), numbers.copy()
        moved[0, 994] += 1
        strange[0, 700] = np.nan
        large[0, data.SIZE] = box.LARGEST + 1000
        large[0, 991] = large[0, 992] * large[0, data.SIZE]
        good = {"name": "a.exe", "size": int(numbers[0, data.SIZE]), "sha256": "ab" * 32, "numbers": text(numbers)}
        program, = self.say(json.dumps([good | {"name": "a" * 1000 + ".exe"}]))
        self.assertTrue(np.array_equal(program.numbers, numbers[0]))
        self.assertEqual((program.size, program.sha256, program.name), (good["size"], good["sha256"], "a" * 256 + ".exe"))
        self.assertEqual(len(self.say(json.dumps([good, good]))), 2)
        cases = {
            "nothing": "", "no list": "3", "no program": "[3]", "very deep": "[" * 100_000, "three programs": [good] * 3, "too few numbers": [good | {"numbers": "AAAAAA=="}], "too many numbers": [good | {"numbers": text(np.append(numbers, 0))}],
            "numbers that do not fit together": [good | {"numbers": text(moved)}], "no number": [good | {"numbers": text(strange)}], "no hash": [good | {"sha256": "../../x"}], "a name in numbers": [good | {"name": 5}], "a list of names": [good | {"name": ["a.exe"]}],
            "a size in words": [good | {"size": str(good["size"])}], "a size with a point": [good | {"size": float(good["size"])}], "a size beyond all": [good | {"size": 10 ** 400}],
            "too large": [good | {"size": box.LARGEST + 1000, "numbers": text(large)}],
        }
        for what, answer in cases.items():
            with self.subTest(what):
                self.assertIsNone(self.say(answer if isinstance(answer, str) else json.dumps(answer)))
        self.assertTrue(data.in_place(large, large[:, data.SIZE]).all())  # So it was the size alone.
        self.assertIsNone(self.answer('await Bun.write(Bun.stdout, " ".repeat(1 << 20) + "[]")'))  # too long to be read to its end

    def test_says_when_podman_fails(self):
        with mock.patch.object(box, "COMMAND", ["sh", "-c", "podman run --no-such-option 2>/dev/null"]):
            self.assertRaisesRegex(RuntimeError, "did not start", box.programs, b"file")


if __name__ == "__main__":
    unittest.main()
