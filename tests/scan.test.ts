import { describe, expect, test } from "bun:test";
import { deflateRawSync } from "node:zlib";
import { unpackModel } from "../src/model.ts";
import { scan } from "../src/scan.ts";
import { ascii, buildPe, concat, noise, ORDINARY, SUSPICIOUS } from "./helpers/pe.ts";
import { buildZip, type File, record, utf8 } from "./helpers/zip.ts";

const model = await unpackModel(new Uint8Array(await Bun.file(new URL("../src/model.bin", import.meta.url)).arrayBuffer()));
const check = (name: string, data: Uint8Array, options: Partial<Parameters<typeof scan>[1]> = {}) => scan(new Blob([data as Uint8Array<ArrayBuffer>]), { name, model: async () => model, ...options });
const zip = (...files: File[]) => buildZip(files);
const NOTHING = { verdict: "nothing-found", findings: [], unchecked: [] };
const ordinary = buildPe(ORDINARY), suspicious = buildPe(SUSPICIOUS), text = ascii("Nothing special here.");

describe("a file on its own", () => {
  test("finds nothing in ordinary files, and does not load the model for them", async () => {
    const never = () => { throw new Error("loaded"); };
    for (const name of ["notes.txt", "photo.jpg", "letter.pdf", "no-ending", ""]) expect(await check(name, text, { model: never })).toEqual(NOTHING as never);
    expect(await check("empty.txt", new Uint8Array(), { model: never })).toEqual(NOTHING as never);
  });
  test("tells programs that look like malware from others", async () => {
    expect(await check("setup.exe", suspicious)).toEqual({ verdict: "threat", findings: [{ code: "suspicious-program", level: "threat", path: ["setup.exe"], count: 1 }], unchecked: [], knowsUntil: "2024-10-18" });
    expect(await check("setup.exe", ordinary)).toEqual({ verdict: "caution", findings: [{ code: "program", level: "caution", path: ["setup.exe"], count: 1 }], unchecked: [], knowsUntil: "2024-10-18" });
  });
  test("draws the line where the model says", async () => {
    const at = async (program: Uint8Array, line: number) => (await check("a.exe", program, { model: async () => ({ ...model, line }) })).verdict;
    expect(await at(ordinary, -99)).toBe("threat");
    expect(await at(suspicious, 99)).toBe("caution");
  });
  test("says what runs when it is opened", async () => {
    expect(await check("a.js", text)).toMatchObject({ verdict: "caution", findings: [{ code: "script" }] });
    expect(await check("a.lnk", text)).toMatchObject({ verdict: "caution", findings: [{ code: "shortcut" }] });
    expect(await check("a.iso", text)).toMatchObject({ verdict: "caution", findings: [{ code: "disk-image" }] });
    expect(await check("a.msi", text)).toMatchObject({ verdict: "caution", findings: [{ code: "program" }] });
    expect(await check("a", ordinary)).toMatchObject({ verdict: "caution", findings: [{ code: "program" }] });
  });
  test("sees through names that hide a program", async () => {
    expect(await check("invoice.pdf", ordinary)).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }], unchecked: [] });
    expect(await check("invoice.pdf.js", text)).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }] });
    expect((await check("invoice.pdf.exe", suspicious)).findings.map((f) => f.code)).toEqual(["disguised", "suspicious-program"]);
  });
});

describe("web pages and SVG images", () => {
  const trick = `<p>One moment</p><script>location.href = atob("aHR0cHM6Ly9leGFtcGxlLmNvbS8=")</script>`, found = { verdict: "caution", findings: [{ code: "hidden-redirect", level: "caution", count: 1 }], unchecked: [] };
  test("says what a page does", async () => {
    for (const name of ["a.html", "a.HTM", "a.xhtml", "a.shtm", "a.svg", "a.html. "]) expect(await check(name, utf8(trick))).toMatchObject(found);
    expect(await check("a.zip", zip({ name: "b/a.html", data: utf8(trick) }))).toMatchObject({ ...found, findings: [{ path: ["a.zip", "b/a.html"] }] });
    expect(await check("a.html", new Uint8Array(Buffer.from(`\uFEFF${trick}`, "utf16le")))).toMatchObject(found);
  });
  test("finds nothing in ordinary pages, or in what does not open as a page", async () => {
    expect(await check("a.html", utf8(`<p>This page has moved</p><script>location.href = "https://example.com/"</script>`))).toEqual(NOTHING as never);
    for (const name of ["a.txt", "a.md", "html"]) expect(await check(name, utf8(trick))).toEqual(NOTHING as never);
  });
  test("says when a page is too large", async () => {
    expect(await check("a.html", utf8(trick + "<iframe srcdoc=a></iframe>".repeat(60)))).toEqual({ verdict: "unchecked", findings: [], unchecked: [{ reason: "too-large", path: ["a.html"], count: 1 }] });
    expect(await check("a.html", concat(utf8(trick), new Uint8Array(10 << 20)))).toEqual({ verdict: "unchecked", findings: [], unchecked: [{ reason: "too-large", path: ["a.html"], count: 1 }] });
  });
});

describe("what could not be checked", () => {
  test("a model that does not load is not mistaken for a good result", async () => {
    const report = await check("a.exe", suspicious, { model: () => Promise.reject(new Error("404")) });
    expect(report).toMatchObject({ verdict: "caution", findings: [{ code: "program" }], unchecked: [{ reason: "no-model", path: ["a.exe"] }] });
    expect(report).not.toHaveProperty("knowsUntil");
  });
  test("programs that are too large or damaged", async () => {
    expect(await check("a.exe", concat(ordinary, new Uint8Array(31 << 20)))).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "too-large" }] });
    expect(await check("a.exe", suspicious.subarray(0, 110))).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "broken" }] });
  });
  test("what is known so far includes it", async () => {
    const reports: unknown[] = [], report = await check("a.zip", zip({ name: "b.7z", data: text }, { name: "c.js", data: text }), { onProgress: (r) => reports.push(r) });
    expect(reports).toHaveLength(2);
    expect(reports[1]).toEqual(report);
  });
  test("other archives", async () => {
    for (const [name, data] of [["a.7z", ascii("7z\xbc\xaf\x27\x1c......")], ["a.zip", ascii("7z\xbc\xaf\x27\x1c......")], ["a.rar", text], ["photo.jpg", ascii("Rar!\x1a\x07......")]] as const) {
      expect(await check(name, data)).toEqual({ verdict: "unchecked", findings: [], unchecked: [{ reason: "unsupported", path: [name], count: 1 }] });
    }
  });
  test("a ZIP that is cut, or only called one", async () => {
    expect(await check("a.zip", zip({ name: "a", data: noise(500) }).subarray(0, 300))).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", text)).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", zip({ name: "b.zip", data: text, claims: { size: 5 } }))).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "broken", count: 1 }] });
  });
});

describe("inside archives", () => {
  test("finds nothing in an ordinary archive", async () => {
    expect(await check("a.zip", zip({ name: "folder/", method: 0 }, { name: "folder/a.txt", data: text }, { name: "b.bin", data: noise(100_000) }))).toEqual(NOTHING as never);
  });
  test("says where, once for each kind of finding", async () => {
    const files = zip({ name: "a.dll", data: ordinary }, { name: "x/b.dll", data: ordinary }, { name: "x/c.exe", data: suspicious }, { name: "read.me", data: text });
    expect(await check("app.zip", files)).toEqual({
      verdict: "threat",
      findings: [{ code: "suspicious-program", level: "threat", path: ["app.zip", "x/c.exe"], count: 1 }, { code: "program", level: "caution", path: ["app.zip", "a.dll"], count: 2 }],
      unchecked: [],
      knowsUntil: "2024-10-18",
    });
  });
  test("looks into archives within archives, whatever they are called", async () => {
    const inner = zip({ name: "c.exe", data: suspicious });
    expect(await check("a.zip", zip({ name: "b.dat", data: inner }))).toMatchObject({ verdict: "threat", findings: [{ path: ["a.zip", "b.dat", "c.exe"] }] });
    expect(await check("a.zip", concat(text, inner))).toMatchObject({ verdict: "threat", findings: [{ path: ["a.zip", "c.exe"] }] });
  });
  test("judges encrypted entries by their names", async () => {
    const report = await check("a.zip", zip({ name: "請求書.pdf.exe", data: noise(50), flags: 1 }, { name: "b.txt", data: noise(50), flags: 1 }, { name: "c.zip", data: noise(50), flags: 1 }));
    expect(report).toEqual({
      verdict: "threat",
      findings: [{ code: "disguised", level: "threat", path: ["a.zip", "請求書.pdf.exe"], count: 1 }],
      unchecked: [{ reason: "encrypted", path: ["a.zip", "請求書.pdf.exe"], count: 3 }],
    });
  });
  test("believes the contents, not the stated size", async () => {
    expect(await check("a.zip", zip({ name: "a.txt", data: suspicious, claims: { size: 0 } }))).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }, { code: "suspicious-program" }], unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", zip({ name: "a.exe", data: suspicious, claims: { size: 5e8 } }))).toMatchObject({ findings: [{ code: "suspicious-program" }], unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", zip({ name: "b.zip", data: zip({ name: "a.exe", data: suspicious }), claims: { size: 5e8 } }))).toMatchObject({ findings: [{ code: "suspicious-program" }], unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", zip({ name: "a.exe", data: concat(ordinary, new Uint8Array(30 << 20)), claims: { size: 5e4 } }))).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "too-large" }, { reason: "broken" }] });
  });
});

describe("files hidden from scanners", () => {
  const EVIL: File = { name: "invoice.pdf.exe", data: suspicious }, HARMLESS: File = { name: "a.txt", data: text };
  const evil = zip(EVIL), harmless = zip(HARMLESS), seen = { verdict: "threat", findings: [{ code: "disguised" }, { code: "suspicious-program" }], unchecked: [{ reason: "broken" }] };

  // Each of these is unpacked by at least one common tool.
  const hidden: Record<string, Uint8Array> = {
    "behind a wrong length of the comment": buildZip([EVIL, { name: "inner.zip", data: harmless, method: 0 }], { commentLength: 5 }),
    "in an archive followed by another": concat(evil, harmless),
    "in an archive followed by an empty one": concat(evil, zip()),
    "in an archive whose comment is another archive": buildZip([EVIL], { comment: harmless }),
    "in an archive that calls itself empty": buildZip([EVIL], { count: 0, directorySize: 0 }),
    "behind a wrong size in the directory": zip({ ...EVIL, method: 0, claims: { listedSize: 3072 } }),
    "in front of all that the directory mentions": zip({ ...EVIL, unlisted: true }, HARMLESS),
    "between what the directory mentions": zip(HARMLESS, { ...EVIL, unlisted: true }, HARMLESS),
    "behind all that the directory mentions": zip(HARMLESS, { ...EVIL, unlisted: true }),
    "by one byte too many": zip({ ...EVIL, packed: concat(new Uint8Array(deflateRawSync(suspicious)), new Uint8Array(1)) }),
    "between two archives": concat(harmless, zip({ ...EVIL, unlisted: true }, HARMLESS)),
    "in what the directory calls a folder": zip({ ...EVIL, name: "folder/", method: 0, claims: { listedSize: 0, localName: EVIL.name as string } }),
  };
  for (const [how, archive] of Object.entries(hidden)) test(how, async () => { expect(await check("a.zip", archive)).toMatchObject(seen); });

  test("entries that only one of their two descriptions calls encrypted, or packed in an unusual way", async () => {
    for (const [reason, one, other] of [["encrypted" as const, { flags: 1 }, { flags: 0 }], ["unsupported" as const, { method: 7 }, { method: 8 }]] as const) for (const [own, listed] of [[one, other], [other, one]]) {
      const packed = new Uint8Array(deflateRawSync(suspicious)), { flags: localFlags = 0, method: localMethod = 8 } = own as { flags?: number; method?: number };
      const report = await check("a.zip", zip({ ...EVIL, packed, method: 8, ...listed, claims: { localFlags, localMethod } }));
      expect(report).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }, { code: "suspicious-program" }] });
      expect(report.unchecked.map((u) => u.reason).sort()).toEqual(["broken" as const, reason].sort());
    }
  });
  test("two ends of the archive that name different directories", async () => {
    const b = buildZip([EVIL], { large: true, count: 1 }), view = new DataView(b.buffer);
    view.setUint32(b.length - 10, 46, true); // the size of the directory, in the old end record
    expect((await check("a.zip", b)).unchecked).toMatchObject([{ reason: "broken" }]);
  });
  test("a program in front of the archive, in a file called .zip", async () => {
    expect((await check("mail.zip", concat(ordinary, evil))).findings).toContainEqual({ code: "disguised", level: "threat", path: ["mail.zip", "invoice.pdf.exe"], count: 1 });
  });
  test("a second name that few tools show", async () => {
    const second = (name: string) => { const n = utf8(name); return concat(record([2, 0x7075], [2, n.length + 5], [1, 1], [4, 0]), n); };
    expect((await check("a.zip", zip({ name: "invoice.pdf.js", extra: second("lib.js"), data: text }))).findings).toMatchObject([{ code: "disguised", path: ["a.zip", "invoice.pdf.js"] }]);
    for (const [name, other] of [["invoice.pdf.js", "lib.txt"], ["lib.txt", "invoice.pdf.js"]] as const) {
      expect(await check("a.zip", zip({ name, extra: second(other), data: text }))).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }], unchecked: [{ reason: "broken" }] });
      expect(await check("a.zip", zip({ name, claims: { localName: other }, data: text }))).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }], unchecked: [{ reason: "broken" }] });
    }
  });
  test("a program whose header lies behind the stated end", async () => {
    const far = concat(suspicious.slice(0, 60), record([4, 60_000]), new Uint8Array(60_000 - 64), suspicious.slice(64));
    for (const claims of [{ listedSize: 40_000 }, { size: 40_000 }, { size: 50_000 }]) expect(await check("a.zip", zip({ name: "photo.jpg", data: far, claims }))).toMatchObject({ findings: [{ code: "disguised" }, { code: "suspicious-program" }], unchecked: [{ reason: "broken" }] });
  });
  test("an inner archive that is larger than stated", async () => {
    const inner = concat(buildZip([{ name: "big", data: noise(1 << 20), method: 0 }]), new Uint8Array(64 << 20));
    expect(await check("a.zip", zip({ name: "b.zip", data: inner, claims: { size: 60e6 } }))).toMatchObject({ unchecked: [{ reason: "too-large", path: ["a.zip", "b.zip"] }, { reason: "broken", path: ["a.zip", "b.zip"] }] });
  });
  test("a blank as DOS wrote it", async () => {
    expect(await check("a.zip", zip({ name: concat(ascii("invoice.pdf"), Uint8Array.of(0xff, 0xff, 0xff), ascii(".js")) }))).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }] });
  });
  test("folders that are none", async () => {
    expect(await check("a.zip", zip({ name: "folder/", method: 0, claims: { localSize: 5 } }))).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "broken", path: ["a.zip", "folder/"] }] });
    expect(await check("a.zip", zip({ name: "folder/", method: 0, claims: { localName: "invoice.pdf.js" } }))).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }], unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", zip({ name: "chart.js/", method: 0 }, { name: "setup.exe\\", method: 0 }))).toEqual(NOTHING as never);
    expect(await check("a.zip", zip({ name: "setup.exe/", data: suspicious, claims: { size: 0 } }))).toMatchObject({ verdict: "threat" });
    expect(await check("a.zip", zip({ name: "invoice.pdf.js/.", data: text }))).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }] });
  });
  test("a damaged end does not hide what could be read", async () => {
    const b = zip({ name: "a.exe", data: concat(suspicious, noise(300_000, 5)) });
    b.fill(0xff, b.length - 70_000, b.length - 300);
    expect(await check("a.zip", b)).toMatchObject({ findings: [{ path: ["a.zip", "a.exe"] }], unchecked: [{ reason: "broken", path: ["a.zip", "a.exe"] }] });
  });
});

describe("limits", () => {
  test("stops at the depth, and says so", async () => {
    let data = zip({ name: "x.exe", data: suspicious });
    for (let i = 0; i < 4; i++) data = zip({ name: `${i}.zip`, data });
    expect(await check("a.zip", data)).toMatchObject({ verdict: "threat", unchecked: [] });
    expect(await check("a.zip", zip({ name: "one-more.zip", data }))).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "too-large", path: ["a.zip", "one-more.zip", "3.zip", "2.zip", "1.zip", "0.zip"] }] });
  });
  test("looks at 10,000 files, and says that there are more", async () => {
    const files = (n: number): File[] => Array.from({ length: n }, (_, i) => ({ name: `${i}.txt`, method: 0 }));
    expect(await check("a.zip", zip(...files(10_000)))).toEqual(NOTHING as never);
    expect(await check("a.zip", zip(...files(9_999), { name: "b.zip", data: zip(...files(5)) }))).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "too-large", path: ["a.zip", "b.zip"], count: 1 }] });
  });
  test("holds no more than 64 MB of inner archives at once", async () => {
    const inner = zip({ name: "zeros", data: new Uint8Array(40 << 20), method: 0 }), both = zip({ name: "inner.zip", data: inner, method: 0 });
    expect(await check("a.zip", zip({ name: "1.zip", data: inner }, { name: "2.zip", data: both }, { name: "3.zip", data: inner })))
      .toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "too-large", path: ["a.zip", "2.zip", "inner.zip"], count: 1 }] });
  }, 30_000);
  test("does not unpack without end", async () => {
    // Twenty programs that unpack to 30 MB each. Together they go beyond the limit.
    const bomb: File = { name: "a.exe", data: concat(ordinary, new Uint8Array((30 << 20) - ordinary.length)) };
    const report = await check("a.zip", zip(...Array<File>(20).fill(bomb)), { timeout: 120_000 });
    expect(report).toMatchObject({ findings: [{ code: "suspicious-program", count: 17 }, { code: "program", count: 3 }], unchecked: [{ reason: "too-large", path: ["a.zip", "a.exe"], count: 3 }] });
  }, 120_000);
  test("judges by name what it may no longer unpack", async () => {
    const bomb: File = { name: "a.txt.exe", data: concat(ordinary, new Uint8Array((30 << 20) - ordinary.length)) };
    const report = await check("a.zip", zip(...Array<File>(18).fill(bomb), { name: "invoice.pdf.exe", data: suspicious }), { timeout: 120_000 });
    expect(report.findings).toContainEqual({ code: "disguised", level: "threat", path: ["a.zip", "invoice.pdf.exe"], count: 1 });
    expect(report.unchecked).toMatchObject([{ reason: "too-large" }]);
  }, 120_000);
  test("reads no more than 8 MB of directory", async () => {
    const files = Array.from({ length: 200 }, (_, i): File => ({ name: `${"x".repeat(50_000)}${i}.txt`, method: 0 }));
    const report = await check("a.zip", zip({ name: "a.js" }, ...files));
    expect(report).toMatchObject({ verdict: "caution", findings: [{ code: "script" }] });
    expect(report.unchecked).toContainEqual({ reason: "too-large", path: ["a.zip"], count: 1 });
  });
  test("does not take long for a long row of archives", async () => {
    const row = concat(zip({ name: "a.js" }), ...Array<Uint8Array>(5000).fill(zip()), zip({ name: "b.txt" })), start = performance.now();
    expect(await check("a.zip", row)).toMatchObject({ findings: [{ code: "script", path: ["a.zip", "a.js"] }], unchecked: [{ reason: "broken", path: ["a.zip"] }] });
    expect(performance.now() - start).toBeLessThan(1000);
  });
  test("is not held up by hostile names or programs", async () => {
    const start = performance.now(), many: { name: string; data: Uint8Array; flags?: number }[] = Array.from({ length: 2000 }, () => ({ name: "", data: new Uint8Array() }));
    await check("a.zip", zip({ name: `${".".repeat(65_000)}x` }, { name: `${" ".repeat(65_000)}x` }, { name: `${". ".repeat(32_000)}x.exe` }));
    const program = concat(buildPe({ sections: many }), new Uint8Array(4 << 20)), view = new DataView(program.buffer);
    for (let i = 1; i < 2000; i++) { view.setUint32(64 + 24 + 224 + 40 * i + 16, program.length, true); view.setUint32(64 + 24 + 224 + 40 * i + 20, 0x200, true); }
    expect(await check("a.exe", program)).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "broken" }] });
    expect(performance.now() - start).toBeLessThan(3000);
  }, 60_000);
  test("tells what it has found so far", async () => {
    const told: string[][] = [];
    await check("a.zip", zip({ name: "a.js" }, { name: "b.js" }, { name: "invoice.pdf.exe", data: suspicious }), { onProgress: (r) => { told.push([r.verdict, ...r.findings.map((f) => f.code)]); } });
    expect(told).toEqual([["caution", "script"], ["threat", "disguised", "script"], ["threat", "disguised", "suspicious-program", "script"]]);
  });
  test("ends in time with what it has", async () => {
    const slow = async () => { await Bun.sleep(60); return model; };
    const report = await check("a.zip", zip({ name: "a.exe", data: suspicious }, { name: "b.exe", data: suspicious }), { timeout: 50, model: slow });
    expect(report).toMatchObject({ verdict: "threat", findings: [{ path: ["a.zip", "a.exe"], count: 1 }], unchecked: [{ reason: "timeout", path: ["a.zip", "b.exe"] }] });
  });
});
