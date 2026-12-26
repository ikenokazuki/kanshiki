import { scanFile } from "../dist/index.js";
import { describe } from "../dist/messages.js";

const $ = (selector) => document.querySelector(selector), root = document.documentElement;

/** Everything is loaded at once. From then on, the browser lets this page load nothing more, not even from the server it came from. */
const loaded = Promise.all(["worker.js", "model.bin"].map(async (name) => {
  const response = await fetch(`../dist/${name}`);
  if (!response.ok) throw new Error(`${name}: ${response.status}`);
  return URL.createObjectURL(await response.blob());
})).then(([worker, model]) => {
  document.head.append(Object.assign(document.createElement("meta"), { httpEquiv: "content-security-policy", content: "default-src 'none'; connect-src blob:; worker-src blob:" }));
  return { worker, model };
});

const TEXT = {
  busy: { en: "Checking", ja: "調べています" },
  unloaded: { en: "Part of this page did not load, so nothing can be checked. Please load the page again.", ja: "このページの一部を読み込めなかったので、検査できません。ページを読み込み直してください。" },
  unreadable: { en: "This could not be read. If it is a folder, pack it into a ZIP archive first.", ja: "読み取れませんでした。フォルダなら、先に ZIP にまとめてください。" },
  inside: { en: "What is in this example", ja: "この見本の中身" },
  wrong: { en: "Was this a false alarm?", ja: "誤った警告でしたか？" },
  how: { en: "Copy this into the form. It is not sent by itself. Names of files are left out, because they can be private.", ja: "下の文を写して、報告の書式に貼ってください。自動では送りません。ファイル名は、知られたくないものかもしれないので省いてあります。" },
  form: { en: "Open the form", ja: "報告の書式を開く" },
};
const say = (text) => text[root.lang];

/** What was checked, the newest first. */
const results = [];
let running = 0;

async function check(files, contents) {
  running++;
  $("#busy").hidden = false;
  for (const file of files) {
    const result = { file, contents, problem: TEXT.unloaded };
    try {
      const parts = await loaded;
      result.problem = TEXT.unreadable;
      result.report = await scanFile(file, parts);
    } catch { /* the card says what the problem is */ }
    results.unshift(result);
    $("#results").prepend(card(result));
  }
  $("#busy").hidden = --running === 0;
}

/** Text from files is only ever used as text, never as HTML. */
function element(name, text = "", ...children) {
  const e = document.createElement(name);
  e.append(text, ...children);
  return e;
}

function card({ file, contents, problem, report }) {
  const { title, lines } = report ? describe(report, root.lang) : { title: say(problem), lines: [] };
  const name = Object.assign(element("p", file.name), { className: "name" });
  const card = Object.assign(element("article", name, element("h3", title), element("ul", "", ...lines.map((line) => element("li", line)))), { className: report?.verdict ?? "unchecked" });
  if (contents) card.append(element("details", element("summary", say(TEXT.inside)), element("pre", contents)));
  else if (report?.findings.length) card.append(falseAlarm(file, report));
  return card;
}

/** The text for a report about a false alarm. */
function falseAlarm(file, report) {
  const text = Object.assign(element("textarea"), { readOnly: true, rows: 12, ariaLabel: say(TEXT.wrong) }), details = element("details", element("summary", say(TEXT.wrong)), element("p", say(TEXT.how)), text, element("p", Object.assign(element("a", say(TEXT.form)), { href: "https://github.com/ikenokazuki/file-scan/issues/new?template=false-alarm.yml", target: "_blank", rel: "noreferrer" })));
  details.addEventListener("toggle", async () => {
    const without = (list) => list.map(({ path, ...rest }) => rest);
    const hash = file.size < 2 ** 28 ? [...new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer()))].map((b) => b.toString(16).padStart(2, "0")).join("") : "?";
    text.value = `SHA-256: ${hash}\nSeen on the demo page, ${new Date().toISOString().slice(0, 10)}\n${JSON.stringify({ ...report, findings: without(report.findings), unchecked: without(report.unchecked) }, null, 1)}`;
  }, { once: true });
  return details;
}

function speak(language) {
  root.lang = language;
  document.title = `file-scan – ${$(`h1 :lang(${language})`).textContent}`;
  $("#busy").setAttribute("aria-label", say(TEXT.busy));
  for (const button of document.querySelectorAll("nav button")) button.setAttribute("aria-pressed", button.value === language);
  $("#results").replaceChildren(...results.map(card));
}

/** An archive with one file in it. The list of contents at the end can call it something else than the file itself does. */
function zip(name, text, listed = name) {
  const [data, own, other] = [text, name, listed].map((s) => new TextEncoder().encode(s)), words = (...numbers) => new Uint16Array(numbers);
  let crc = -1;
  for (const byte of data) { crc ^= byte; for (let i = 0; i < 8; i++) crc = crc >>> 1 ^ (crc & 1 && 0xedb88320); }
  const facts = [20, 0x800, 0, 0, 0x21, ~crc, ~crc >>> 16, data.length, 0, data.length, 0];
  return [words(0x4b50, 0x0403, ...facts, own.length, 0), own, data, words(0x4b50, 0x0201, 20, ...facts, other.length, 0, 0, 0, 0, 0, 0, 0, 0), other, words(0x4b50, 0x0605, 0, 0, 1, 1, 46 + other.length, 0, 30 + own.length + data.length, 0, 0)];
}

/** Harmless: the "programs" are sentences, and the command says hello. */
const PAGE = `<button onclick="navigator.clipboard.writeText('echo hello')">Copy</button>\n<p>To continue, press Windows key + R, then Ctrl + V and Enter.</p>\n`;
const EXAMPLES = {
  disguised: () => [zip("invoice.pdf.exe", "Not really a program."), "invoice.zip", "invoice.zip\n  invoice.pdf.exe"],
  page: () => [[PAGE], "invoice.html", PAGE],
  contradiction: () => [zip("invoice.pdf.js", "// Nothing to run here.", "notes.txt"), "documents.zip", "documents.zip\n  notes.txt         (says the list of contents)\n  invoice.pdf.js    (says the file itself)"],
  ordinary: () => [["Milk, bread, apples"], "shopping.txt", "Milk, bread, apples"],
};

$("nav").addEventListener("click", ({ target }) => { if (target.value) speak(target.value); });
$("#examples").addEventListener("click", ({ target }) => {
  const example = EXAMPLES[target.closest("button")?.value];
  if (!example) return;
  const [parts, name, contents] = example();
  check([new File(parts, name)], contents);
});
$("#file").addEventListener("change", ({ target }) => { check([...target.files]); target.value = ""; });
addEventListener("dragover", (event) => { event.preventDefault(); root.classList.add("dragging"); });
for (const end of ["dragleave", "drop"]) addEventListener(end, () => root.classList.remove("dragging"));
addEventListener("drop", (event) => { event.preventDefault(); check([...event.dataTransfer.files]); });

speak((navigator.languages.find((l) => /^(en|ja)\b/.test(l)) ?? "en").slice(0, 2));
