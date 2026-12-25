import base64
import contextlib
import hashlib
import io
import json
import random
import re
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import numpy as np

import box
import data
import fake
import winget

UNTIL = int(np.datetime64("2027-01-03", "D").astype(int))


def manifest(package, version="1.0", url="https://example.com/a.exe", sha256="0" * 64, kind="inno", **more):
    return json.dumps({"PackageIdentifier": package, "PackageVersion": version, "InstallerType": kind, "Installers": [{"Architecture": "x64", "InstallerUrl": url, "InstallerSha256": sha256.upper()}]} | more)  # JSON is YAML, too


class GitHub:
    """Stands in for GitHub: commits, the files they added, and what those contain."""

    def __init__(self):
        self.commits, self.files, self.texts, self.asked = [], {}, {}, []

    def add(self, day, title, **files):
        commit = f"{len(self.commits):040x}"
        self.commits.append((day, commit, title))
        self.files[commit] = [(name.replace("__", "."), "ADDED") for name in files]
        self.texts |= {f"HEAD:{name.replace('__', '.')}": text for name, text in files.items()}
        return commit

    def package(self, name, day=UNTIL, version="1.0", description="A tool", title=None, change="ADDED", **more):
        commit, stem = self.add(day, f"New version: {title or name} version {version} (#1)"), f"manifests/{name}/{version}/{name}"
        self.files[commit] = [(f"{stem}{ending}.yaml", change) for ending in (".installer", ".locale.de-DE", ".locale.en-US", "")]
        self.texts |= {f"HEAD:{stem}.installer.yaml": manifest(name, version, **more), f"HEAD:{stem}.locale.en-US.yaml": f"PackageName: Some tool\nShortDescription: {description}\nTags:\n- 7\n- word"}
        return commit

    def __call__(self, *arguments):
        self.asked.append(arguments)
        options = dict(a.split("=", 1) for a in arguments if "=" in a)
        if arguments[0] != "graphql":
            day, page, size = int(np.datetime64(options["since"][:10], "D").astype(int)), int(options["page"]), int(options.get("per_page", 30))
            assert options["since"][10:] == "T00:00:00Z" and options["until"] == f"{options['since'][:10]}T23:59:59Z", options
            return [{"sha": commit, "commit": {"message": f"{title}\n\nmore"}} for d, commit, title in reversed(self.commits) if d == day][size * page - size:size * page]
        query, answer = options["query"], {}
        for name, commit in re.findall(r'(\w+): object\(oid: "(\w+)"\)', query):
            answer[name] = {"associatedPullRequests": {"nodes": [{"files": {"nodes": [{"path": path, "changeType": change} for path, change in self.files[commit]]}}] if self.files[commit] else []}}
        for name, expression in re.findall(r'(\w+): object\(expression: ("[^"]*")\)', query):
            text = self.texts.get(json.loads(expression))
            answer[name] = None if text is None else {"text": text}
        assert 0 < len(answer) <= 50, "GitHub does not answer large questions"
        return {"data": {"repository": answer}}


class Choice(unittest.TestCase):
    def choose(self, *titles, known=(), seed=1):
        return [titles[int(commit)] for _, commit, _ in winget.choose([(UNTIL, str(i), title) for i, title in enumerate(titles)], set(known), random.Random(seed))]

    def test_the_last_version_of_each_product(self):
        titles = ["New version: Vendor.Tool version 1.2 (#3)", "New version: Vendor.Tool version 1.1 (#2)", "Update: Vendor.Tool.Portable to 1.0", "Update: vendor.other version 3"]
        self.assertEqual(sorted(self.choose(*titles)), [titles[0], titles[3]])

    def test_three_of_each_publisher(self):
        titles = [f"Vendor.Tool{i} version 1" for i in range(30)] + [f"Other{i}.Tool version 1" for i in range(30)]
        self.assertEqual(sum(title.startswith("Vendor") for title in self.choose(*titles)), 3)
        self.assertEqual(len(self.choose(*titles)), 33)

    def test_what_changes_often_does_not_come_first(self):
        titles = [f"Vendor{i}.Tool version {j}" for i in range(20) for j in range(10 if i < 10 else 1)]
        often = [int(re.search(r"\d+", title).group()) < 10 for seed in range(300) for title in self.choose(*titles, seed=seed)[:10]]
        self.assertAlmostEqual(sum(often) / len(often), .5, delta=.05)

    def test_not_what_the_store_has_or_what_is_removed(self):
        titles = ["New package: Notepad++.Notepad++ version 9", "Update: 腾讯.QQ to 10", "Remove version: Vendor.Gone version 1", "Automatic deletion of Vendor.Old 1", "Vendor.Remover version 2", "A change to the rules", "Add One,Inc.AT&T version 1"]
        self.assertEqual(sorted(self.choose(*titles, known={("notepad", "notepad")})), sorted([titles[1], titles[4], titles[6]]))
        self.assertEqual(winget.choose([(UNTIL, "0", titles[6])], set(), random.Random(1)), [(UNTIL, "0", winget.plain("One,Inc.AT&T"))])

    def test_what_the_store_got_lately(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertEqual(winget.lately(folder, UNTIL), set())
        days = np.array([UNTIL - 90, UNTIL - 91, UNTIL])
        fake.save(folder / "ordinary/a.npz", fake.numbers(3, 1), day=days, owner=np.array(["a, inc.", "b", "c"]), product=np.array(["tool one", "tool", "tool"]))
        self.assertEqual(winget.lately(folder, UNTIL), {("ainc", "toolone"), ("c", "tool")})


class Catalogue(unittest.TestCase):
    def setUp(self):
        self.github = self.enterContext(mock.patch.object(winget, "gh", GitHub()))

    def look_up(self):
        return list(winget.look_up([(day, commit, winget.plain(re.search(winget.NAME, title).group())) for day, commit, title in self.github.commits]))

    def test_all_changes_of_a_day(self):
        for i in range(250):
            self.github.add(UNTIL - i % 2, f"title {i}")
        self.github.add(UNTIL, "title 250")
        self.assertEqual([title for *_, title in winget.registered(UNTIL)], [f"title {i}" for i in range(250, -1, -2)])
        self.assertEqual(len(self.github.asked), 2)

    def test_what_is_needed_of_a_manifest(self):
        self.github.package("Vendor.Tool.Cli", day=UNTIL - 2, url="https://example.com/x.exe", sha256="ab" * 32)
        self.assertEqual(self.look_up(), [winget.Entry(UNTIL - 2, "Vendor.Tool.Cli", "1.0", "https://example.com/x.exe", "ab" * 32, winget.LARGEST)])

    def test_a_version_is_not_a_number(self):
        self.github.add(UNTIL, "Vendor.Tool", **{"a__installer__yaml": manifest("Vendor.Tool").replace('"1.0"', "1.10")})
        self.assertEqual(self.look_up()[0].version, "1.10")

    def test_a_version_that_replaces_the_last_one(self):
        self.github.package("Vendor.Tool", change="RENAMED")
        self.assertEqual(self.look_up()[0].package, "Vendor.Tool")

    def test_the_installer_that_fits(self):
        def one(architecture, name, **more):
            return {"Architecture": architecture, "InstallerUrl": f"https://example.com/{name}", "InstallerSha256": "0" * 64} | more
        cases = {
            "x64.exe": dict(Installers=[one("arm64", "arm.exe"), one("x64", "x64.exe"), one("x86", "x86.exe")]),
            "own.exe": dict(kind="wix", Installers=[one("x64", "a.msi"), one("x64", "own.exe", InstallerType="exe")]),
            "a.zip": dict(kind="zip", NestedInstallerType="portable", Installers=[one("neutral", "a.zip")]),
            "a.msix": dict(kind="msix", Installers=[one("x64", "a.msix")]),
            None: dict(kind="zip", NestedInstallerType="msi", Installers=[one("x64", "a.zip")]), "": dict(Installers=[one("arm64", "arm.exe")]), " ": dict(Installers=[one("x64", "a.exe", InstallerUrl="http://example.com/a.exe")]),
        }
        for i, options in enumerate(cases.values()):
            self.github.package(f"Vendor.Tool{i}", **options)
        found = self.look_up()
        self.assertEqual([entry if isinstance(entry, str) else entry.url.split("/")[-1] for entry in found], ["x64.exe", "own.exe", "a.zip", "a.msix"] + ["no program for ordinary PCs"] * 3)
        self.assertEqual([entry.largest for entry in found[:4]], [winget.LARGEST] * 2 + [winget.LARGEST_ARCHIVE] * 2)

    def test_what_is_not_a_new_version(self):
        self.github.package("Vendor.Changed", change="MODIFIED")
        self.github.files[self.github.package("Vendor.NoRequest")] = []
        self.github.package("Vendor.Gone")
        self.github.texts = {}
        self.assertEqual(self.look_up(), ["no new version", "no new version", "removed since"])

    def test_a_manifest_that_makes_no_sense(self):
        for text in ("a: b: c", "3", "", "a: " + "[" * 600, "PackageIdentifier: A.B", "PackageIdentifier: A.B\nPackageVersion: 1\nInstallers: 3", manifest("Vendor.Tool", sha256="123"), manifest("Tool"), manifest(["Vendor.Tool"])):
            self.github.add(UNTIL, "Vendor.Tool", **{"a__installer__yaml": text})
            self.assertEqual(self.look_up()[-1], "a manifest that makes no sense", text[:100])

    def test_a_title_that_names_another_product(self):
        # Else a product could come again and again, under other names.
        self.github.package("Vendor.Tool", title="Another.Name")
        self.assertEqual(self.look_up(), ["another product than its title says"])

    def test_attack_tools_are_not_even_downloaded(self):
        self.github.package("Vendor.KeyGen")
        self.github.package("Vendor.One", description="Cracks everything")
        self.github.package("Vendor.Two")
        self.github.package("Vendor.Three")
        self.github.texts["HEAD:manifests/Vendor.Two/1.0/Vendor.Two.locale.en-US.yaml"] = "PackageName: Two\nTags:\n- games\n- aimbot"
        self.github.texts["HEAD:manifests/Vendor.Three/1.0/Vendor.Three.locale.en-US.yaml"] = "PackageName: A keylogger"
        self.assertEqual(self.look_up(), ["attack tool"] * 4)

    def test_without_a_description(self):
        self.github.add(UNTIL, "Vendor.Tool", **{"a__installer__yaml": manifest("Vendor.Tool")})
        self.github.add(UNTIL, "Vendor.Other", **{"b__installer__yaml": manifest("Vendor.Other"), "b__locale__en-US__yaml": "Tags:"})
        self.assertEqual([entry.package for entry in self.look_up()], ["Vendor.Tool", "Vendor.Other"])

    def test_asks_in_small_portions(self):
        for i in range(60):
            self.github.package(f"Vendor{i}.Tool")
        self.assertEqual([entry.package for entry in self.look_up()], [f"Vendor{i}.Tool" for i in range(60)])
        self.assertEqual(len(self.github.asked), 6)


class Asking(unittest.TestCase):
    def test_asks_again(self):
        answers = [subprocess.TimeoutExpired("gh", 120), subprocess.CompletedProcess([], 1, '{"errors": [], "data": null}', "HTTP 502"), subprocess.CompletedProcess([], 0, "unfinished {", ""), subprocess.CompletedProcess([], 0, '{"a": 1}', "")]
        with mock.patch.object(subprocess, "run", side_effect=answers) as run, mock.patch.object(winget.time, "sleep") as sleep:
            self.assertEqual(winget.gh("x", "-f", "y"), {"a": 1})
        self.assertEqual((run.call_args.args[0], sleep.call_count), (["gh", "api", "x", "-f", "y"], 3))

    def test_gives_up_in_the_end(self):
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "HTTP 401: Bad credentials")), mock.patch.object(winget.time, "sleep") as sleep:
            self.assertRaisesRegex(RuntimeError, "Bad credentials", winget.gh, "x")
        self.assertGreaterEqual(sum(call.args[0] for call in sleep.call_args_list), 60)  # as long as GitHub asks those to wait who ask too often


class Downloads(unittest.TestCase):
    CONTENT = {"/a.exe": b"MZ" + bytes(5000), "/large": bytes(3000), "/a%20b-%E6%B5%B7.exe": b"MZ", "/a[1-3].exe": b"MZ"}

    @classmethod
    def setUpClass(cls):
        cls.asked = asked = []

        class Server(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                content = cls.CONTENT.get(self.path)
                self.send_response(302 if self.path == "/moved" else 404 if content is None and self.path[1:] not in ("heavy", "endless", "slow", "slower") else 200)
                if self.path == "/moved":
                    self.send_header("Location", "/a.exe")
                if self.path == "/heavy":
                    self.send_header("Content-Length", "3000")
                with contextlib.suppress(OSError):
                    if self.path == "/slower":
                        self.flush_headers()
                        self.trickle(b"X: x\r\n")
                    self.end_headers()
                    self.wfile.write(content or b"")
                    while self.path == "/endless":
                        self.wfile.write(bytes(1000))
                    if self.path == "/slow":
                        self.trickle(b"x")

            def trickle(self, some):
                for _ in range(80):
                    self.wfile.write(some)
                    time.sleep(.1)

            def log_message(self, *_):
                pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        cls.server.daemon_threads = True
        cls.addClassCleanup(cls.server.server_close)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.shutdown)

    def download(self, path, content=b"", largest=winget.LARGEST):
        return winget.download(f"http://127.0.0.1:{self.server.server_port}{path}", hashlib.sha256(content).hexdigest(), largest)

    def test_the_registered_file(self):
        program = self.CONTENT["/a.exe"]
        self.assertEqual(self.download("/a.exe", program), program)
        self.assertEqual(self.download("/a.exe", b"another"), "another file than registered")
        self.assertEqual(self.download("/missing"), "not there")
        self.assertEqual(winget.download("https://no-such-host.invalid/", "", 1), "not there")
        for path in ("/a b-海.exe", "/a%20b-海.exe", "/a[1-3].exe"):
            self.asked.clear()
            self.assertEqual(self.download(path, b"MZ"), b"MZ")
            self.assertEqual(len(self.asked), 1)

    def test_follows_a_server_only_to_encrypted_places(self):
        # What it names could be a service of this very machine.
        self.asked.clear()
        self.assertEqual(self.download("/moved", self.CONTENT["/a.exe"]), "not there")
        self.assertEqual(self.asked, ["/moved"])

    def test_not_too_much(self):
        self.assertEqual(self.download("/large", largest=2999), "too large")
        self.assertEqual(self.download("/heavy", largest=2999), "too large")  # It says so itself. None of it was sent.
        self.assertEqual(self.download("/endless", largest=2999), "too large")
        self.assertEqual(len(self.download("/large", bytes(3000), largest=3000)), 3000)

    def test_not_too_long(self):
        for path in ("/slow", "/slower"):
            with self.subTest(path), mock.patch.object(winget, "LONGEST", 1):
                start = time.monotonic()
                self.assertEqual(self.download(path), "too slow")
                self.assertLess(time.monotonic() - start, 4)

    def test_never_more_in_memory_than_agreed(self):
        lock, held, most = threading.Lock(), 0, 0
        def get(i):
            nonlocal held, most
            with lock:
                held += 1
                most = max(most, held)
            return i
        for i, result in enumerate(winget.ahead(get, range(100), 5)):
            self.assertEqual(result, i)
            with lock:
                held -= 1
        self.assertEqual((i, held), (99, 0))
        self.assertLessEqual(most, 6)  # five are waiting or on their way, and one is in use


class Week(unittest.TestCase):
    def setUp(self):
        self.github = self.enterContext(mock.patch.object(winget, "gh", GitHub()))
        self.enterContext(mock.patch.object(winget, "FEWEST", 2))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "ordinary/2027-01-03.npz"
        self.files = {}
        numbers = fake.numbers(400, 1)

        def programs(file):
            i, *names = file.decode().split("|")
            return None if names == ["bad"] else [box.Program(name, int(numbers[int(i) + j, 0]), f"{int(i) + j:064x}", numbers[int(i) + j]) for j, name in enumerate(names)]
        self.enterContext(mock.patch.object(box, "programs", programs))
        self.enterContext(mock.patch.object(winget, "download", self.download))
        self.numbers, self.largest = numbers, []

    def download(self, url, _, largest):
        self.largest.append(largest)
        return self.files[url]

    def package(self, name, file, **options):
        url = f"https://example.com/{len(self.files)}"
        self.files[url] = f"{4 * len(self.files)}|{file}".encode() if "large" not in file else file
        self.github.package(name, url=url, **options)

    def collect(self, wanted=100):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            winget.main([str(self.folder), "2027-01-03", "--wanted", str(wanted)])
        return json.loads(out.getvalue())

    def test_from_the_catalogue_to_the_store(self):
        self.package("Vendor.Tool", "app/a.exe|b.dll", day=UNTIL - 6, version="1.2", kind="zip")
        self.package("Other.Thing.Portable", "")
        self.package("Third.Thing", "bad")
        self.package("Fourth.Thing", "too large")
        self.package("Fifth.Thing", "a.exe|MyInjector.dll")
        self.package("Sixth.KeyGen", "")
        self.package("Seventh.Early", "", day=UNTIL - 7)
        self.package("Eighth.Late", "", day=UNTIL + 1)
        self.package("Tenth.Thing", "", day=UNTIL - 3, version="1.0")
        self.package("Tenth.Thing", "", day=UNTIL - 2, version="1.1")
        self.github.add(UNTIL, "Update: Ninth.Thing to 1")
        seen = self.collect()
        file = data.load(self.path, "x", *data.SOFTWARE)
        rows = {name: (owner, product, day, counts) for name, owner, product, day, counts in zip(file["name"].tolist(), file["owner"].tolist(), file["product"].tolist(), file["day"].tolist(), file["counts"].tolist())}
        self.assertEqual(rows, {
            "Vendor.Tool 1.2: app/a.exe": ("vendor", "tool", UNTIL - 6, True), "Vendor.Tool 1.2: b.dll": ("vendor", "tool", UNTIL - 6, True),
            "Other.Thing.Portable 1.0": ("other", "thing", UNTIL, True), "Fifth.Thing 1.0: a.exe": ("fifth", "thing", UNTIL, True), "Tenth.Thing 1.1": ("tenth", "thing", UNTIL - 2, True),
        })
        i = file["name"].tolist().index("Vendor.Tool 1.2: b.dll")
        self.assertTrue((file["x"][i] == self.numbers[1]).all())
        self.assertEqual((file["size"][i], file["sha256"][i]), (self.numbers[1, 0], f"{1:064x}"))
        self.assertEqual(seen, {"registrations": 9, "chosen": 8, "programs": 5, "broke its container": 1, "too large": 1, "attack tool": 2, "no new version": 1})
        self.assertEqual([path.name for path in self.path.parent.iterdir()], [self.path.name])
        self.assertEqual(sorted(self.largest), [winget.LARGEST] * 5 + [winget.LARGEST_ARCHIVE])

    def test_stops_when_there_is_enough(self):
        for i in range(40):
            self.package(f"Vendor{i}.Tool", "")
        self.assertEqual(self.collect(wanted=7)["programs"], 7)
        self.assertEqual(len(data.load(self.path)["x"]), 7)

    def test_next_week_brings_other_products(self):
        for i in range(8):
            self.package(f"Vendor{i}.Tool", "")
        self.assertEqual(self.collect(wanted=5)["programs"], 5)
        first = set(data.load(self.path)["owner"].tolist())
        self.path.rename(self.path.with_name("2026-12-27.npz"))
        self.assertEqual(self.collect()["chosen"], 3)
        self.assertEqual(set(data.load(self.path)["owner"].tolist()) | first, {f"vendor{i}" for i in range(8)})

    def test_attack_tools_in_an_archive(self):
        self.package("Vendor.Tool", "keygen.exe|scanner.dll")
        self.package("Vendor.Defender", "rootkit.dll")
        self.package("Vendor.Scanner", "rootkit.dll")
        self.assertEqual(self.collect() | {"registrations": 0, "chosen": 0}, {"registrations": 0, "chosen": 0, "attack tool": 2, "programs": 2})
        self.assertEqual(sorted(data.load(self.path)["name"].tolist()), ["Vendor.Scanner 1.0: rootkit.dll", "Vendor.Tool 1.0: scanner.dll"])

    def test_never_writes_over_a_week(self):
        for i in range(3):
            self.package(f"Vendor{i}.Tool", "")

        def another_run(*arguments):
            self.path.write_text("of another run")
            return self.download(*arguments)
        with mock.patch.object(winget, "download", another_run):
            self.assertRaises(FileExistsError, self.collect)
        self.assertRaisesRegex(SystemExit, "is there already", self.collect)
        self.assertEqual([path.read_text() for path in self.path.parent.iterdir()], ["of another run"])

    def test_a_store_that_is_not_there(self):
        self.folder /= "typo"
        self.assertRaises(FileNotFoundError, self.collect)
        self.assertEqual(self.github.asked, [])  # It says so before all the work.

    def test_too_few_are_a_failure(self):
        self.package("A.Tool", "")
        self.assertRaisesRegex(SystemExit, "Only 1 programs", self.collect)
        self.assertFalse(self.path.exists())
        self.package("B.Tool", "")
        self.assertEqual(self.collect()["programs"], 2)

    def test_leaves_nothing_behind_when_it_is_interrupted(self):
        for i in range(3):
            self.package(f"Vendor{i}.Tool", "")
        with mock.patch.object(data, "load", side_effect=data.Broken("no")):
            self.assertRaises(data.Broken, self.collect)
        self.assertEqual(list(self.folder.rglob("*.*")), [])


if __name__ == "__main__":
    unittest.main()
