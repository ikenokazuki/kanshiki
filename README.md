# Kanshiki（鑑識）

**Warns about dangerous files inside the browser, without sending them anywhere.**

Services with end-to-end encryption cannot scan what they carry: the server never sees it. This library looks at a file where it is readable, in the browser of the person who is about to save it. It never runs the file, and nothing about the file leaves the page. In Japanese, *kanshiki* is forensics: a close look at the evidence.

**[Try it in your browser](https://ikenokazuki.github.io/kanshiki/)** · [日本語](README.ja.md) · [How the accuracy was measured](docs/ACCURACY.md)

<img src="docs/images/demo.png" width="560" alt="The page to try it out. An archive with invoice.pdf.exe in it was dropped there, and the page says: This may be malware. Do not open it.">

## What it tells you

| Verdict | What was found |
|---|---|
| `threat` | A Windows program that resembles malware, or a name that hides what a double click does (`invoice.pdf.exe`, a program called `photo.jpg`, letters turned around) |
| `caution` | A file that runs something when it is opened: a program, a script, a shortcut, a disk image. Or a web page or SVG image that opens another address and hides which one |
| `unchecked` | Something could not be looked at: a password, an unsupported archive, a damaged file, too large, too slow |
| `nothing-found` | Nothing unusual about name and type. **This does not mean that the file is safe** |

ZIP archives are opened, and so are archives inside them. What could not be checked is always listed, whatever the verdict.

Some archives are built so that a scanner sees other files than the tool that unpacks them later. This library follows every path that a tool is known to take through an archive, and also reports such an archive as damaged (`broken`). [How this was tested](docs/ACCURACY.md#archives-that-contradict-themselves).

## How good it is

| | Result |
|---|---|
| Malware that arrived in November and December 2026 (292 Windows programs) | **153 recognized (52%)** |
| Ordinary Windows programs from publishers the model never saw (4,342) | 20 false alarms (0.46%) |
| Ordinary ZIP archives with Windows software (1,877) | 6 false alarms (0.32%) |
| Ordinary web pages (9,158) and SVG images (1,290) | 2 and 0 false alarms (0.02% and 0%) |
| Added to your page | 22 KB, and 322 KB more when there is a program to judge (compressed) |
| Time for a program of 10 MB | 0.2 to 0.4 seconds in the browsers on our small server |

**It misses about half of new malware**, and for web pages and SVG images we cannot say how many deceptive ones it notices. Use it as one more pair of eyes where there would otherwise be none, not in place of the antivirus software on the computer. [How this was measured](docs/ACCURACY.md), and where it is weak.

## Use it

```bash
npm install kanshiki
```

```js
import { scanFile } from "kanshiki";
import { describe } from "kanshiki/messages";

const report = await scanFile(file, { name: "invoice.zip" }); // a Blob, or a File, which has its own name

if (report.verdict !== "nothing-found") {
  const { title, lines } = describe(report, "en"); // or "ja"
  showWarning(title, lines);
}
```

A report looks like this:

```js
{
  verdict: "threat",
  findings: [
    { code: "disguised", level: "threat", path: ["invoice.zip", "invoice.pdf.exe"], count: 1 },
    { code: "script", level: "caution", path: ["invoice.zip", "tools/run.js"], count: 3 }, // the first of three
  ],
  unchecked: [{ reason: "encrypted", path: ["invoice.zip", "notes.txt"], count: 2 }],
  knowsUntil: "2024-10-18", // only if a program was judged
}
```

`code` is one of a few fixed words or the name of a [rule](rules/README.md). `describe()` has a sentence for each of them.

`knowsUntil` is the day until which the model knows malware. When that is more than 90 days ago, `describe()` adds that newer malware may go unnoticed. With the current model, it always does.

Names in a report come from the file. Treat them as text, never as HTML. `describe()` already makes characters visible that turn text around.

### Options of `scanFile(file, options)`

| Option | Meaning |
|---|---|
| `name` | What the file is called. Needed for a `Blob`, because the name decides what a double click does |
| `signal` | An `AbortSignal` that ends the scan, even before its turn has come |
| `timeout` | Milliseconds, 30,000 if not given. What was found by then is still reported |
| `worker`, `model` | Where `worker.js` and `model.bin` are served, if your bundler does not place them. If the model there cannot be read, or not within a third of the `timeout`, the one that came with this version is used |

Each scan runs in a Web Worker of its own, which is ended afterwards. Scans wait for each other.

### Serving the two extra files

Vite and webpack 5 place `worker.js` and `model.bin` by themselves. With other tools, copy them from `kanshiki/worker` and `kanshiki/model.bin` to your server and say where they are:

```js
await scanFile(file, { name, worker: "/assets/kanshiki-worker.js", model: "/assets/kanshiki-model.bin" });
```

They have to come from the same origin as the page. This content security policy is enough: `script-src 'self'; worker-src 'self'; connect-src 'self'`.

### Without a browser

```js
import { readFile } from "node:fs/promises";
import { scan, unpackModel } from "kanshiki/core";

const model = async () => unpackModel(await readFile(new URL(import.meta.resolve("kanshiki/model.bin"))));
const report = await scan(new Blob([await readFile("setup.exe")]), { name: "setup.exe", model });
```

## What it does not do

- **It looks into Windows programs, web pages and SVG images, and into nothing else.** Documents, PDF files and scripts are recognized by type and name only.
- **On web pages and SVG images it knows only one trick so far**: the page opens another address and hides which one. A fake login page that does not do this goes unnoticed. [Rules](rules/README.md) for two other tricks are in testing. We also tried a model for such pages and dropped it, because it did not hold up on real attachments.
- It does not open encrypted ZIP files, RAR, 7z or other archives. It says so in `unchecked`, and still judges the names in an encrypted ZIP.
- It does not judge programs larger than 30 MB or pages larger than 10 MB, and it stops reading a page that holds dozens of others. It says so in `unchecked`.
- It does not verify signatures. Signed malware is where it is weakest: it recognized 10 of 51.
- Someone who has the model and the rules can shape a file so that it passes. This is true of every scanner that runs on the reader's side.

Limits: 5 archives inside each other, which may take 64 MB together, 10,000 files and folders, 512 MB unpacked in total.

## Browsers

Chrome and Edge 103, Firefox 114, Safari 16.4, or newer. The tests run in Chromium 160, Firefox 162 and WebKit 27, with the same results to the last digit. It has not been tried on real phones.

## Take part

A rule for a new trick is one small file and contains no code. [CONTRIBUTING.md](CONTRIBUTING.md) lists what else can be done in one sitting and how to set everything up, and [ROADMAP.md](ROADMAP.md) what is planned. To try the library, run `bun run demo`.

There is no malware in this repository. The tests build harmless files that only have the shape of dangerous ones. If the library passes over a part of a file without saying so, please [tell us privately](SECURITY.md).

## License

[Apache-2.0](LICENSE). The model was trained on the published features of [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024). See [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
