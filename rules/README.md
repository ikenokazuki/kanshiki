# Rules for web pages and SVG images

A rule describes something that pages do when they trick people. It is one file with words to look for, and it cannot contain code. So a new rule cannot harm anyone who uses the library, and you do not have to know TypeScript to write one.

When a rule fires, the report gets a `caution` with the sentence of the rule. It never says that a page is malicious, only what the page does.

## A rule

```yaml
# The page takes you to another address and hides which one. A page that has moved is ordinary: it says plainly where to.
status: testing
message:
  en: opens another address and hides which one
  ja: 行き先を隠したまま、別のページを開こうとしています
all:
  - script: ["location.href =", "location.replace("]
  - script: ["atob(", "fromCharCode("]
    fact: [encoded-address]
  - fact: [little-text]
examples:
  suspicious:
    - <script>location.href = atob("aHR0cHM6Ly9leGFtcGxlLmNvbS8=")</script>
    - …
  ordinary:
    - <script>location.replace("https://example.com/new")</script>
    - …
sources:
  - https://attack.mitre.org/techniques/T1027/017/
```

The name of the file is the name of the rule. Programs that use the library see it, so it does not change later.

| Field | What to write |
|---|---|
| `status` | `testing`. Such a rule is tested, but not published. [How it becomes `active`](#from-testing-to-active) |
| `message` | What the page does, so that it fits after the name of a file: “invoice.html” *opens another address and hides which one*. In English and Japanese. If you know only one of them, write the same in both and say so in your pull request |
| `all` | The conditions, at least two. **All** of them have to be met. One is met if **any** of its words is found, or any of its facts is true |
| `examples` | At least three short pieces of a page on which the rule has to fire, and three on which it must not. A piece that begins with `<svg` is read as an image. If there is a colon or a `#` next to a blank in it, put it in single quotes, because these mean something in YAML |
| `sources` | At least one public description of the trick, so that others can check the rule |

### Places

| Place | What is searched |
|---|---|
| `script` | The scripts, one at a time, with `onclick` and the like and `javascript:` addresses. If several conditions are about scripts, the same script has to meet them all |
| `anywhere` | The text that people see, the attributes, written like `[href=https://example.com/]`, and the scripts |

### Facts

| Fact | True if |
|---|---|
| `encoded-address` | A script holds a web address in base64, hexadecimal digits, character codes or `%` signs, in reverse order, or in pieces that stand next to each other. It does not find every way to hide one |
| `embedded-file` | The page holds a program or an archive, a script with any text in base64 or codes, or at least 1,000 bytes of data that is not a picture, a font, sound or film. A link to save a table or a note does not count |
| `little-text` | There are fewer than 600 letters to read |
| `little-code` | The scripts have fewer than 30,000 characters, apart from data in them |

If you need another fact, open an issue. Facts are code, in [src/page.ts](../src/page.ts).

### How words are compared

Capital letters, blanks and line breaks do not matter, and neither do tags in the middle of a word or the kind of quotation marks. `"po" + "wer"` is read as `power`, `a["b"]` as `a.b`, and what stands in base64 inside a script is searched as well. So write words the way people write them: `Win + R` also finds `<kbd>WIN</kbd>+<kbd>r</kbd>`. This has a price: a word is also found inside a longer one, such as `location =` in `cellLocation = 1`. The shorter the word, the more often that happens.

There are no regular expressions, because with some of them a hostile page could keep the scan busy.

If two conditions need the same words, give the list a name where it stands first, and use it in others: `[&keys ["Ctrl + V", "⌘ + V"], "paste"]`, then `[*keys, "Win + R"]`.

## What makes a good rule

- **One sign alone is never enough.** We counted 9,154 ordinary pages: 721 of them use the clipboard. A rule that warned about every copy button would teach people to ignore warnings.
- **Describe what the page does, not what it looks like.** Names, colours and texts are different tomorrow.
- **Think of the ordinary pages that do the same.** Manuals, reports with a button to save a table, pages that have moved. Put them under `ordinary`.

Rules can be avoided. Someone who knows them can write a page that does the same and passes, and we do not chase every disguise. For example, code is not run to see what it puts together, and what an SVG image defines with `<!ENTITY>` is not looked up. They are there for the many pages that are not made with such care.

## Only harmless pieces

- Nothing from a real attack: no files, no addresses, no texts. Addresses are at `example.com`, commands are like `echo hello`.
- No names or logos of real companies.
- One or two lines that show what the rule looks for, not a complete and convincing page. This repository should not become a collection of templates.

## Try it

```bash
bun test tests/rules.test.ts
bun scripts/false-alarms.ts ~/some-folder-with-ordinary-pages
```

The second command lists every page in the folder on which a rule fires, also for rules in testing. Saved web pages, reports and manuals are good material.

## From testing to active

We merge a rule when the tests pass and it says something that no other rule says. To make it `active`, a maintainer runs all rules once over ordinary pages that nobody looked at while the rule was written: files from repositories, web pages, and SVG images, more than 1,000 of each. **In each of these, one rule may fire on 0.5% of the pages at most, and all rules together on 1%.** The rule also has to fire on **at least 8 of 10** harmless demonstrations of the trick, which others published and which somebody chose who does not know the rule. These limits are not changed because of a result. If a rule misses one, it can be improved and tried again, on new pages. [How the first rules did](../docs/ACCURACY.md#web-pages-and-svg-images). A rule that turns out to disturb people goes back to `testing` in the next version.
