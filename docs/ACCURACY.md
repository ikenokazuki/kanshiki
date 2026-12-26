# How the accuracy was measured

The model and its line (a score of 1.8389) were fixed first. Then each set below was measured once. Nothing was changed afterwards to improve the numbers. Only the rules for web pages had a second try, [on new pages](#web-pages-and-svg-images). The tests in this repository fail if the model, the line or the calculation change.

Ranges are 95% confidence intervals.

## The model

900 small decision trees read 881 numbers from a Windows program: its headers, sections, imports, and telling words in its text. They were trained on

- the features that [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) publishes of about 207,000 malicious and harmless Windows programs that first appeared from June 23 to October 19, 2024, and
- the same features of 21,373 ordinary programs by 19,746 publishers, released by December 2024, from GitHub releases and the catalogue of the Windows package manager. They matter: the model that EMBER2024 publishes itself raised an alarm for 22 of 136 ordinary programs.

## Malware that people really received

292 Windows programs that reached [MalwareBazaar](https://bazaar.abuse.ch/) between November 17 and December 23, 2026: 236 from 103 known families, at most five of each, and 56 without a family name. They were chosen by date, family and name before any of them was read, used only for this measurement, and deleted. Programs above 30 MB were left out.

| | Recognized | |
|---|---|---|
| **All** | **153 of 292** | **52.4%** (46.7 to 58.1) |
| .NET | 55 of 66 | 83.3% |
| 32-bit | 43 of 94 | 45.7% |
| 64-bit | 55 of 132 | 41.7% |
| Without a signature | 143 of 241 | 59.3% |
| **With a signature** | 10 of 51 | **19.6%** |
| **Without a family name** | 15 of 56 | **26.8%** |

What the model learned from is two years older than what it was measured on. Expect it to recognize less as time goes on, until it is trained again.

For comparison, on the same files and the same day:

| | Recognized | Alarms on 208 ordinary programs |
|---|---|---|
| file-scan | 52.4% | not measured on these: some were used in training |
| [ClamAV](https://www.clamav.net/) 1.4.3, does not run in a browser. Its signatures were newer than the samples | 24.7% | 0 |

ClamAV's number may surprise. Its 3.6 million official signatures were loaded, and it read every file without an error. It recognized all 25 samples of WannaCry, njRAT, AsyncRAT, DCRat and coin miners, but only 5 of 62 from 23 families of information stealers (file-scan: 20 and 35). In [a study by Splunk](https://www.splunk.com/en_us/blog/security/how-good-is-clamav-at-detecting-commodity-malware.html) from 2022, it recognized 60% of 416,561 samples of all kinds from the same source. We used its default settings and no signatures from others.

## Ordinary programs

Publishers were divided before training. These are from the fifth that the model never saw.

| | False alarms | |
|---|---|---|
| All | 20 of 4,342 | 0.46% (0.30 to 0.71) |
| from the catalogue of the Windows package manager | 0 of 752 | |
| from GitHub releases | 20 of 3,590 | 0.56% |

None of 200 widely used programs raised an alarm, among them 7-Zip, WinRAR, Notepad++, Steam and yt-dlp. The model had learned from many of their publishers, so this says little about software that it does not know.

Many of the 20 are small tools by single developers. Very small programs without any description of themselves look suspicious to the model, too.

Attack tools, cheats and piracy tools are not counted here. The model raised an alarm for 1 of 83.

## Ordinary ZIP archives

One archive holds many programs, so false alarms could add up. They do not:

| | False alarms | |
|---|---|---|
| One archive from each of 1,806 publishers that the model never saw | 6 | 0.33% (0.15 to 0.72) |
| 71 larger archives of 30 to 150 MB, 16 of them with more than 100 programs | 0 | |

None of these archives was wrongly called broken. Neither was any of 1,495 other files of this format, such as Java and Python packages and machine learning models, nor any of the 659 Office documents in the test collection of Apache POI that are not damaged themselves. In 163 of the 1,877, something was beyond the limits, usually a program larger than 30 MB, and was reported as not checked.

Outside a browser, on a small server, the usual archive took 0.15 seconds and the slowest 5 seconds. In browsers on the same server, an archive of 54 MB with 18 programs took 1.6 seconds (WebKit) to 2.8 seconds (Firefox).

A program that is cut off, for example because a download was interrupted, looks stranger to the model than a whole one. Of 710 ordinary programs, most of which the model had learned from, 4 raised an alarm when they were whole, and up to 42 (6%) when we cut them off. Such a program is always reported as damaged, too.

## Archives that contradict themselves

A ZIP archive describes each file twice, and tools differ in which description they believe. An attacker can use this to show one file to a scanner and another to the reader. [Researchers found 14 kinds of such differences](https://www.usenix.org/conference/usenixsecurity25/presentation/you) among 50 programs and libraries, and the malware GootLoader [came in hundreds of archives in a row](https://expel.com/blog/gootloaders-malformed-zip/).

So we built 40,000 archives with random contradictions, up to several at once: false sizes, names, methods and positions, files that the directory does not mention, more than one directory, archives hidden in files and comments, missing and additional bytes. Each hides a harmless program that the model takes for malware. We unpacked them with 7-Zip 25.01, Info-ZIP UnZip 6.0, libarchive 3.8.7 (once by the directory and once from front to back), libzip 1.11.4 and Python.

| | Archives |
|---|---|
| At least one tool got the program out | 27,646 |
| – the library judged this program, too | 27,520 (99.5%) |
| – it did not, but reported that something could not be checked | 126 |
| – it reported nothing | **0** |

It also reported all of 37 archives that we built by hand, most of them for a single way in which one of these tools differs from the others. Contradictions that nobody has thought of yet may still work.

## Names

The rules for disguised names raised no alarm on 37,528 names of ordinary programs, apart from one test file that really is a program called `.pdf`, and none on 488,000 different names of ordinary files.

## Web pages and SVG images

No model judges these, but [rules](../rules/README.md) that look for something deceptive pages do. We wrote three with the help of 6,632 ordinary pages. Then we froze them, and ran them once over pages that nobody had looked at. The limits were set before. In each group of ordinary pages, one rule may raise a false alarm on 0.5% at most, and all together on 1%. A rule also has to notice at least 8 of 10 pages that really do what it is about. An AI model that had seen neither the rules nor the code chose these from public repositories.

| Rule | Noticed | False alarms | |
|---|---|---|---|
| `hidden-redirect`: opens another address and hides which one | **10 of 10** | 2 of 10,448 | **Part of the library** |
| `asks-to-run-command`: copies a command and tells you to run it | 6 of 10 | 0 | In testing, so not part of the library |
| `builds-download`: puts a file together and saves it | 1 of 7. We found no more | 1 | In testing, so not part of the library |

| Ordinary pages, only with the rule in the library | False alarms | |
|---|---|---|
| HTML files from public repositories: exports from office programs and other tools, reports, manuals, forms, games, invoices in several languages | 0 of 4,158 | 0% (0.00 to 0.09) |
| Web pages as they were saved from the web, from [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) | 2 of 5,000 | 0.04% (0.01 to 0.15) |
| SVG images from public repositories: drawings, charts, maps, icons, animations | 0 of 1,290 | 0% (0.00 to 0.30) |

Only 12 of the SVG images contain scripts, so this says little about such images.

**How many deceptive pages it notices, we cannot say.** Of the ten pages, one demonstrates an attack. The others are small tools and private pages that hide an address for harmless reasons. We also found 53 recent HTML files and 2 SVG images that had reached people as attachments, too few to prove anything.

This was the second try. The first rules raised as few false alarms, but noticed only 6, 5 and 7 (in the order of the table) of ten pages that an AI model had written for each trick. We changed them with the help of pages that others had published, and collected everything above anew. We did not try a third time.

After this measurement, a review found two mistakes in the code that reads pages. It took some plain addresses for hidden ones, and it said nothing when it stopped reading a page that holds dozens of others. Both are corrected. To see whether that changes the numbers, we compared both versions on the ten deceptive pages and on 29,791 ordinary pages and images, those above and 19,343 others. The rule fires on the same ones as before.

**What it gets wrong.** Among these 29,791, it fires on seven:

- Three hold much the same script, which sends visitors on to an address that it works out. That is what the rule is about, but the pages count as ordinary.
- Two decode something else, such as a login token, and then open an address that anybody can read.
- One is a login page that decodes its settings and goes to an address from the link.
- One holds scripts that a tool had packed to make the site faster.

A page of 10 MB with 140,000 scripts, the largest that is read, took 0.6 to 0.8 seconds in the browsers on our small server. The slowest page that we could build on purpose took about 8 seconds. We looked for such pages by repeating small pieces at random.

## The calculation

The numbers are only worth something if this code calculates them exactly like the code that was measured. It gave the same score for 5,298 programs from the ordinary ZIP archives above, for 710 others, and for 6,562 damaged copies. The browser tests compare every number in three browsers.

## What was not measured

- Real phones, and Safari itself (WebKit, on which it is built, was tested)
- Microsoft Defender on the same files
- The tools built into Windows and macOS for opening ZIP archives
- Malware for other systems, and in documents, PDF files and scripts
