"""One week: from the stored numbers to a new model, or to the reasons why there is none.

python3 follow/week.py <store> <model in use> <last day of the week> <where to put the result>"""
import argparse
import json
from pathlib import Path

import numpy as np

import data
import judge
import learn
import model
from clean import clean

WEEKS = 13  # How far back new malicious files are learned from.
LEAST = 1000  # Fewer new malicious files than this do not make a model better (README.md says how this was found).


def run(folder, current, until, days=7, weeks=WEEKS, least=LEAST, least_ordinary=learn.LEAST, **how):
    """current: the model in use. until: the last day, counted from 1970. days: the length of a "week"."""
    store = data.read(folder)
    files, software = store["malicious"], store["ordinary"]
    age = (until - files["day"]) // days  # Week 0 is not learned from, but used to compare the new model with the one in use.
    recent = np.flatnonzero((age >= 0) & (age <= weeks))
    scores = np.full(len(age), np.nan)
    scores[recent] = model.score(current, data.to_numbers(files["steps"][recent]))
    fit, counts = np.zeros(len(age), bool), []
    for week in range(weeks + 1):
        rows = np.flatnonzero(age == week)
        fit[rows], count = clean(files["family"][rows], scores[rows], int(((until - store["left_out"]) // days == week).sum()), judging=week == 0)
        counts.append(count)
    learned, judged = ({name: a[fit & which] for name, a in files.items()} for which in (age > 0, age == 0))
    result = {"until": str(np.datetime64(until, "D")), "published": False, "reasons": [], "checks": {}, "watch": {}, "model": None, "notes": store["notes"], "weeks": counts}
    result["learned_from"] = {"base": len(store["base"]["steps"]), "malicious": len(learned["steps"]), "ordinary": int((software["group"] == "learn").sum())}

    if len(learned["steps"]) < least:
        result["reasons"].append(f"{len(learned['steps'])} new malicious files are too few to learn from ({least} are needed)")
    if len(judged["steps"]) < judge.FEWEST:
        result["reasons"].append(f"{len(judged['steps'])} malicious files of this week are too few to judge with ({judge.FEWEST} are needed)")
    if result["reasons"]:
        return result

    new = learn.learn(store["base"], learned, of(software, "learn"), least=least_ordinary, **how)
    sets = {"this week's malware": judged["steps"], "malware of 2024": store["fixed"]["steps"]}
    for name, prefix in (("gate", ""), ("watch", "watch: ")):
        part = of(software, name)
        sets |= {f"{prefix}older software": part["steps"][part["day"] <= learn.NEWER], f"{prefix}newer software": part["steps"][part["day"] > learn.NEWER]}
    checks, flagged = judge.judge(new, current, sets, store["popular"], float(store["fixed"]["first"]))
    result["checks"] = {name: text for name, (_, text) in checks.items()}
    result["reasons"] = [f"{name}: {text}" for name, (passed, text) in checks.items() if not passed]
    result["watch"] = {name[7:]: f"{int(flags.sum())} reported of {len(flags)}" for name, flags in flagged.items() if name.startswith("watch: ")}
    if not result["reasons"]:
        result |= {"published": True, "model": new.file}
    return result


def of(software, group):
    return {name: a[software["group"] == group] for name, a in software.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("store")
    parser.add_argument("current", type=Path)
    parser.add_argument("until", type=lambda day: int(np.datetime64(day, "D").astype(int)))
    parser.add_argument("out", type=Path, help="a folder that does not exist yet")
    parser.add_argument("--least", type=int, default=LEAST)
    parser.add_argument("--threads", type=int, default=0)
    options = parser.parse_args()
    if options.out.exists():
        parser.error(f"{options.out} exists already. The model of another week in it could be taken for this week's")
    result = run(options.store, options.current.read_bytes(), options.until, least=options.least, threads=options.threads)
    options.out.mkdir(parents=True)
    if (file := result.pop("model")) is not None:
        (options.out / "model.bin").write_bytes(file)
    text = json.dumps(result, indent=1)
    (options.out / "result.json").write_text(text)
    print(text)
