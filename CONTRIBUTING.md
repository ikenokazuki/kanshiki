# Contributing

Contributions are welcome under the Apache License 2.0, in English or Japanese（日本語の issue・PR も歓迎します）.

## Things you can do in one sitting

You do not have to know the whole code for any of these.

| | What you send | When it is accepted |
|---|---|---|
| **A rule for web pages, or words of your language for an existing one** | One file in `rules/`, or a line in one. [How to write a rule](rules/README.md) | The tests pass. A new rule starts in testing, and is published after [we have measured it](rules/README.md#from-testing-to-active) |
| **A false alarm** | An issue with the name and version of the software, the official address where you got it, its SHA-256 and the report | Always. Please do not attach the file |
| **Ordinary software that the model should know** | One line in [follow/software.txt](follow/software.txt) | It meets the conditions at the top of that file |
| **A trick with names, or an ending that runs something** | A change in `src/name.ts` or `src/kind.ts`, with a test | It raises no alarm on our list of 488,000 names of ordinary files |
| **An archive that shows us other files than the tool that unpacks it** | Code that builds it, like in `tests/scan.test.ts`, and the name and version of the tool | The library reports it, or your change makes it. If it passes without a word, [tell us privately first](SECURITY.md) |

Trying the library on a real phone and telling us the result and the time helps, too. We have none to test with.

## Set up

You need [Bun](https://bun.sh) 1.5.0.

```bash
bun install --frozen-lockfile
bun run typecheck
bun run test
bun run build
```

The browser tests download three browsers first: `bunx playwright install`, then `bun run test:e2e`. The code that keeps the model up to date is in Python and has [its own page](follow/README.md).

| Folder | What is in it |
|---|---|
| `src/` | The library. `scan.ts` is the best place to start reading |
| `rules/` | What suspicious web pages do |
| `demo/` | The page to try it out |
| `follow/` | Learning a new model, and the conditions it has to meet |
| `tests/`, `e2e/` | Tests in Bun, and in three browsers |

## Ground rules

- **No malware, anywhere.** Not in the code, not in issues, not in private reports. Name the SHA-256 instead. The tests build harmless files that only have the shape of dangerous ones.
- New features and fixes come with a test that fails without them.
- The library has no dependencies, and it asks for nothing but its own two files. Both stay that way.
- A report never calls a file safe, and the documentation says only what was measured. If your change makes a number wrong, say so in the pull request.
- Limits for false alarms and conditions for models are not relaxed because of a result.
- We use [Conventional Commits](https://www.conventionalcommits.org/).

## What you cannot rebuild

The model learns from a store that is not public, so nobody outside can train exactly the same one. The store will hold numbers from malware that we may use but not pass on. It also says which software judges a new model, and that would help someone who wants to get malware past it.

You can check everything else: how the numbers and scores are calculated (`src/pe.ts`, `src/model.ts`), how a model is learned and judged (`follow/`), and most of what the first model learned from, which [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) publishes.
