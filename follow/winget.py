"""Adds the numbers of a week's new Windows software to the store: of what was registered with winget, the public catalogue of Microsoft.

python3 follow/winget.py <store> <last day of the week>

Nothing is run, and no file is written to the disk, only its numbers and names. Needs Podman, curl, and `gh` with access to GitHub. Prints only totals."""
import argparse
import hashlib
import json
import random
import re
import subprocess
import time
import urllib.parse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

import numpy as np
import yaml

import attack
import box
import data

WANTED, FEWEST = 800, 20  # Programs. With fewer, something is wrong with the catalogue, the network or this code.
OF_ONE_PUBLISHER = 3
AGAIN = 13 * 7  # Days until a product is taken again. Without this, versions of what changes most often would fill the store.
AT_ONCE = 25  # Commits in one question. GitHub fails to answer much larger ones.
LARGEST, LARGEST_ARCHIVE = 30_000_000, 60_000_000  # Bytes. The library judges no larger programs, but smaller ones in larger archives.
LONGEST, DOWNLOADS = 60, 8  # Seconds for each file, and files at the same time. They are in memory only.
WITHOUT_PROGRAMS = {"msi", "wix", "msstore", "font", "pwa"}  # at least none that the library would judge
NAME = r'[^.\s\\/:*?"<>|]+(\.[^.\s\\/:*?"<>|]+)+'  # as the catalogue allows them
CATALOGUE = "repos/microsoft/winget-pkgs/commits"


class Entry(NamedTuple):
    day: int
    package: str  # publisher.product
    version: str
    url: str
    sha256: str
    largest: int  # bytes


def collect(store, until, wanted=WANTED):
    path = Path(store, "ordinary", f"{np.datetime64(until, 'D')}.npz")
    if path.exists():
        raise SystemExit(f"{path} is there already")
    path.parent.mkdir(exist_ok=True)
    with ThreadPoolExecutor(7) as pool:
        commits = [commit for day in pool.map(registered, range(until, until - 7, -1)) for commit in day]
    chosen = choose(commits, lately(store, until), random.Random(until))
    seen, rows = Counter({"registrations": len(commits), "chosen": len(chosen)}), []
    for entry, file in ahead(fetch, look_up(chosen), DOWNLOADS):
        programs = [] if isinstance(file, str) else box.programs(file)
        if not programs:
            seen[file if isinstance(file, str) else "broke its container" if programs is None else "no program in it"] += 1
        for program in programs or ():
            if attack.tool(entry.package, program.name):
                seen["attack tool"] += 1
            else:
                rows.append((entry, program))
        if len(rows) >= wanted:
            break
    seen["programs"] = len(rows)
    if len(rows) < FEWEST:
        raise SystemExit(f"Only {len(rows)} programs: {json.dumps(seen)}")
    save(path, rows)
    return seen


def registered(day):
    """What was changed in the catalogue on one day, the last first: [(day, commit, title)]."""
    date, found = np.datetime64(day, "D"), []
    while True:
        page = gh("-X", "GET", CATALOGUE, "-f", f"since={date}T00:00:00Z", "-f", f"until={date}T23:59:59Z", "-f", "per_page=100", "-f", f"page={len(found) // 100 + 1}")
        found += [(day, commit["sha"], commit["commit"]["message"].split("\n")[0]) for commit in page]
        if len(page) < 100:
            return found


def lately(store, until):
    """The products of which the store got a program not long ago."""
    known = set()
    for path in Path(store).glob("ordinary/*.npz"):
        with np.load(path) as file:
            known |= {(data.plain(owner), data.plain(product)) for owner, product, day in zip(file["owner"], file["product"], file["day"]) if day > until - AGAIN}
    return known


def choose(commits, known, chance):
    """[(day, commit, product)] in random order: the last change of each product, and not many for one publisher."""
    last, publishers, chosen = {}, Counter(), []
    for day, commit, title in commits:
        package = re.search(NAME, title)
        if package and not re.search("remov|delet", title[:package.start()], re.I):
            last.setdefault(plain(package.group()), (day, commit))
    products = sorted(last.keys() - known)
    chance.shuffle(products)
    for product in products:
        if publishers[product[0]] < OF_ONE_PUBLISHER:
            publishers[product[0]] += 1
            chosen.append((*last[product], product))
    return chosen


def owner_and_product(package):
    owner, product = package.lower().split(".", 1)
    return owner, re.sub(r"\.(portable|beta|cli|gui|app)$", "", product)


def plain(package):
    return tuple(map(data.plain, owner_and_product(package)))


def look_up(chosen):
    """For each of the chosen commits an Entry, or why there is none."""
    for i in range(0, len(chosen), AT_ONCE):
        days, commits, products = zip(*chosen[i:i + AT_ONCE])
        requests = ask(f'object(oid: "{commit}") {{ ... on Commit {{ associatedPullRequests(first: 1) {{ nodes {{ files(first: 20) {{ nodes {{ path changeType }} }} }} }} }} }}' for commit in commits)
        paths = []
        for request in requests:  # A version that replaces the last one counts as renamed.
            added = [file["path"] for node in request["associatedPullRequests"]["nodes"] for file in node["files"]["nodes"] if file["changeType"] in ("ADDED", "RENAMED")]
            installers, locales = [path for path in added if path.endswith(".installer.yaml")], sorted((path for path in added if ".locale." in path), key=lambda path: ".locale.en" not in path)
            paths.append((installers[0], *locales[:1]) if installers else ())
        # As the catalogue is now: some versions are removed again after a few days.
        texts = iter(ask(f'object(expression: {json.dumps(f"HEAD:{path}")}) {{ ... on Blob {{ text }} }}' for some in paths for path in some))
        for day, product, some in zip(days, products, paths):
            found = [(next(texts) or {}).get("text") for _ in some]
            yield "no new version" if not some else "removed since" if found[0] is None else read(day, product, *found)


def read(day, product, installer, locale=None):
    try:
        manifest = yaml.load(installer, yaml.BaseLoader)  # It keeps version 1.10 as it is.
        fitting = [one for one in ({**manifest, **one} for one in manifest["Installers"]) if one["Architecture"] in ("x64", "x86", "neutral") and one["InstallerUrl"].startswith("https://")
                   and not WITHOUT_PROGRAMS & {one.get("InstallerType"), one.get("NestedInstallerType")}]
        package = manifest["PackageIdentifier"]
        if plain(package) != product:  # A title is only what somebody wrote, but it was what choose() went by.
            return "another product than its title says"
        if attack.tool(package, *describe(locale)):
            return "attack tool"
        if not fitting:
            return "no program for ordinary PCs"
        sha256 = fitting[0]["InstallerSha256"].lower()
        if not re.fullmatch("[0-9a-f]{64}", sha256):
            raise ValueError
        largest = LARGEST_ARCHIVE if fitting[0].get("InstallerType") in ("zip", "msix", "appx") else LARGEST
        return Entry(day, package, manifest["PackageVersion"], fitting[0]["InstallerUrl"], sha256, largest)
    except (AttributeError, KeyError, RecursionError, TypeError, ValueError, yaml.YAMLError):
        return "a manifest that makes no sense"


def describe(locale):
    about = yaml.load(locale or "", yaml.BaseLoader) or {}
    return [text for text in (about.get("PackageName"), about.get("ShortDescription"), *about.get("Tags", ())) if isinstance(text, str)]


def ask(objects):
    """Asks GitHub about several objects of the catalogue at once."""
    query = " ".join(f"a{i}: {one}" for i, one in enumerate(objects))
    return list(gh("graphql", "-f", f'query={{ repository(owner: "microsoft", name: "winget-pkgs") {{ {query} }} }}')["data"]["repository"].values()) if query else []


def gh(*arguments):
    for pause in (3, 10, 60, 0):
        try:
            done = subprocess.run(["gh", "api", *arguments], capture_output=True, text=True, timeout=120)
            if done.returncode == 0:
                return json.loads(done.stdout)
            problem = done.stderr.strip()
        except (ValueError, subprocess.TimeoutExpired) as e:
            problem = type(e).__name__
        time.sleep(pause)
    raise RuntimeError(f"GitHub does not answer: {problem[:200]}")


def fetch(entry):
    return (entry, download(entry.url, entry.sha256, entry.largest)) if isinstance(entry, Entry) else (None, entry)


def download(url, sha256, largest):
    """The file, or why there is none."""
    url = urllib.parse.quote(url, safe="%/:=&?~#+!$,;'@()*[]")
    done = subprocess.run(["curl", "--silent", "--fail", "--globoff", "--location", "--proto-redir", "=https", "--max-time", str(LONGEST), "--max-filesize", str(largest), url], stdout=subprocess.PIPE)
    if done.returncode:
        return {28: "too slow", 63: "too large"}.get(done.returncode, "not there")
    return done.stdout if hashlib.sha256(done.stdout).hexdigest() == sha256 else "another file than registered"


def ahead(function, items, n):
    """Like map(), but works on the next items already. Never holds more than n results, because they can be large."""
    with ThreadPoolExecutor(n) as pool:
        waiting = deque()
        for item in items:
            waiting.append(pool.submit(function, item))
            if len(waiting) == n:
                yield waiting.popleft().result()
        while waiting:
            yield waiting.popleft().result()


def save(path, rows):
    entries, programs = zip(*rows)
    owners, products = zip(*(owner_and_product(entry.package) for entry in entries))
    unfinished = path.with_suffix(".unfinished")
    try:
        with open(unfinished, "wb") as file:
            np.savez_compressed(
                file, format=1, x=np.stack([program.numbers for program in programs]), size=np.array([program.size for program in programs]), day=np.array([entry.day for entry in entries]),
                owner=np.array(owners), product=np.array(products), sha256=np.array([program.sha256 for program in programs]), counts=np.ones(len(rows), bool),
                name=np.array([f"{entry.package} {entry.version}" + (f": {program.name}" if program.name else "") for entry, program in rows]),
            )
        data.load(unfinished, "x", *data.SOFTWARE)
        path.hardlink_to(unfinished)  # fails if another run was faster
    finally:
        unfinished.unlink(missing_ok=True)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("store")
    parser.add_argument("until", type=lambda day: int(np.datetime64(day, "D").astype(int)))
    parser.add_argument("--wanted", type=int, default=WANTED)
    print(json.dumps(collect(**vars(parser.parse_args(arguments)))))


if __name__ == "__main__":
    main()
