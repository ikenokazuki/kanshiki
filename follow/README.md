# Keeping the model up to date

Malware changes every week. A model that is left alone misses more and more of it. The code in this folder learns a new model from new files, checks that it is no worse than the one in use, and otherwise says why there is no new model. No one has to look at it for that.

There is no malware here, and none is needed. Everything works with the numbers that [src/pe.ts](../src/pe.ts) calculates from a program. A program cannot be put together again from them.

## What happens in a week

`python3 follow/week.py <store> <model in use> <last day of the week> <where to put the result>`

1. **Clean** ([clean.py](clean.py)). Sources of malware also contain ordinary files, and the same thing in a thousand variants. Files that the model in use finds clearly harmless are left out, and so is everything after the twentieth file of one kind. If more than 30% of a week look harmless, the whole week is left out.
2. **Learn** ([learn.py](learn.py)). Three models of 300 decision trees that differ only by chance, averaged. The line above which a program is reported is drawn on ordinary software from publishers that the models had not seen.
3. **Judge** ([judge.py](judge.py)). The new model is published only if all of this is true:

| Judged on | Condition |
|---|---|
| Ordinary software from publishers that the new model did not learn from: versions until December 2024, and newer ones | Each time 1% or less is reported, and at most half a point more than by the model in use |
| 200 widely used programs | None is reported |
| Malware of the last seven days. It is not learned from yet | At least as much is found as by the model in use |
| 5,000 malicious files from the end of 2024, which no model learned from | At most 5 points less are found than by the very first model |
| Size and speed | 380 KB compressed, one second for a program of 10 MB |
| The calculation | The library gives the same scores as the model that was learned |

With fewer than 100 programs in one of these rows, there is no new model either. These conditions are not to be relaxed because of a result. All scores come from the published code in `src/` and the finished file, not from the training library.

`result.json` tells what was left out, what was seen under each condition, and the reasons if there is no new model. It holds only totals. A signed release is made by [scripts/release.ts](../scripts/release.ts), and servers fetch it with [src/update.ts](../src/update.ts).

## The store

A folder of NumPy archives. [data.py](data.py) reads them, and refuses files whose numbers cannot be right. Some numbers of a program follow from others, and that shows when they are not where they belong. It matters: when we moved a part of the numbers of all malicious files by one place, the model learned that damage instead of the malware, found 98% of the damaged files of the last week, and would have been published.

| File | Content |
|---|---|
| `base.npz` | 72,344 files of [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) from June to October 2024: 32,550 malicious, 39,794 not |
| `fixed.npz`, `popular.npz` | The 5,000 malicious files and the 200 widely used programs from the table above |
| `ordinary/*.npz` | Ordinary software with its publisher, product and date |
| `malicious/*.npz` | New malicious files, one archive for each day, and the days of files that were left out because they are known as ordinary software |

The publisher of ordinary software decides what it is used for. Four fifths of the publishers are learned from. The software of the others only judges models. A fifth of that does not even do that: it shows whether the conditions still protect software that they do not look at.

## New ordinary software

New malicious files alone do not make a model better. It has to see new ordinary software as well, or it reports more of that, too.

`python3 follow/winget.py <store> <last day of the week>` adds what was registered with [winget](https://github.com/microsoft/winget-pkgs), the public catalogue of Microsoft, in seven days. The first two weeks brought 335 and 250 programs. After three months, we expect about 100 a week, because of the first rule. It needs [Podman](https://podman.io), curl, and [`gh`](https://cli.github.com) with access to GitHub.

- **A product once in 13 weeks, and three products of one publisher a week.** Of the 5,000 registrations of a week, a hundred can be versions of one product. Without this rule they would fill the store.
- **Only what the library would judge:** programs of up to 30 MB. From a ZIP archive, which can have 60 MB, the largest program and the largest library.
- **The file that was registered,** by its SHA-256, and only if the catalogue still has it. What takes longer than a minute to download is left out.
- **No attack tools, game cheats or piracy tools.** They are made of the same parts as malware. [attack.py](attack.py) goes by what their makers say about them, never by a score: leaving out what a model reports would hide its false alarms.

[weekly.yml](../.github/workflows/weekly.yml) does this every Monday on GitHub Actions. The store is a second, private repository there: the name of this one with `-data` at the end. The secret `DATA_KEY` holds a deploy key that may write to it.

No program is run or written to the disk. Each file goes from memory into a container of its own, which has no network, no place to write to and one minute ([box.py](box.py)). Numbers, a name and a hash come out, and nothing of that is believed before it is checked.

## Does it work?

We played 2024 again: a first model from three months of files, then ten times four weeks through `week.py`, which saw only what had arrived by then. Afterwards, both the first model, left alone, and the one in use judged 12,356 malicious files of the next four weeks.

| | Left alone | Kept up to date |
|---|---|---|
| Malware found | 66.8% | **70.8%** |
| Ordinary software reported, from publishers that neither had learned from | 15 of 4,404 | 21 of 4,404 |

Eight of the ten times, there was a new model. The first time, there was nothing to learn from yet. The seventh time, the new model found less of the latest malware than the one in use. On average, the eight reported 0.42% of the software that no condition looks at.

A part of the gain comes from a line that lies a little lower. On this software, at the same false alarms, the gain is 1.2 points instead of 4. It is 3.2 points if the last four weeks are learned from, too, instead of being held back for judging. In real weeks, only the last one is held back.

We also broke the files of the last weeks on purpose:

| What was wrong | What came of it |
|---|---|
| 30% of the files were ordinary software | Nothing was published |
| 20% were ordinary software | Published, and as good as the model in use, on malware and on software |
| No malicious files at all, or thousands of copies of one program with small changes | Nothing was published |
| Numbers missing, all zero, or moved by one place, in all or in one part | Nothing was published |

## Where the settings come from

EMBER2024 has files from every week of a year, so the past can be played again: learn from the first three months, add what came later, and see how much is found of the malware after that. False alarms are the same in every row (0.3 to 1.0%, averaged), on software of other publishers. The rule for choosing was written down before the first run: the best result wins, but less old data, a smaller weight and a shorter time win if the difference is within one point, because such differences are chance.

| Old data | New malicious files | Weight | Found, Sep-Oct 2024 | Found, June 2024 |
|---|---|---|---|---|
| a third | none | | 69.2% | 70.7% |
| a third | 1,000 from the last 13 weeks | half | 71.1% | 72.7% |
| a third | 2,000 from the last 13 weeks | half | 71.8% | 72.9% |
| **a third** | **3,000 from the last 13 weeks** | **half** | **73.1%** | **73.4%** |
| a third | 3,000 from the last 13 weeks | the same | 73.8% | 74.2% |
| a third | 10,000 from the last 13 weeks | half | 73.8% | 74.4% |
| a third | 10,000 from the last 13 weeks | the same | 74.8% | 73.9% |
| a third | 9,000 from all weeks since | half | 71.9% | 74.5% |
| all | none | | 68.3% | 69.7% |
| all | 3,000 from the last 13 weeks | half | 73.1% | 72.9% |
| all | 3,000 from the last 13 weeks | the same | 73.3% | 74.1% |

So 1,000 new files already help. With fewer, which we did not try, nothing is learned (`LEAST` in [week.py](week.py)).

"Weight" is that of all new malicious files together, compared with the old ones. New ordinary software was added in every row but matters: without it, new malicious files brought nothing, because more new ordinary software was reported as well.

## Tests

```bash
pip install -r follow/requirements.txt   # and Bun, for the scores, and Podman, for the container
bun run test:follow
```
