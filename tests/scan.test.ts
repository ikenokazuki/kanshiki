import { describe, expect, test } from "bun:test";
import { unpackModel } from "../src/model.ts";
import { scan } from "../src/scan.ts";
import { ascii, buildPe, concat, noise, ORDINARY, SUSPICIOUS } from "./helpers/pe.ts";
import { buildZip, type File } from "./helpers/zip.ts";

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
    expect(await check("setup.exe", suspicious)).toEqual({ verdict: "threat", findings: [{ code: "suspicious-program", level: "threat", path: ["setup.exe"], count: 1 }], unchecked: [] });
    expect(await check("setup.exe", ordinary)).toEqual({ verdict: "caution", findings: [{ code: "program", level: "caution", path: ["setup.exe"], count: 1 }], unchecked: [] });
  });
  test("says what runs when it is opened", async () => {
    expect(await check("a.js", text)).toMatchObject({ verdict: "caution", findings: [{ code: "script" }] });
    expect(await check("a.lnk", text)).toMatchObject({ verdict: "caution", findings: [{ code: "shortcut" }] });
    expect(await check("a.iso", text)).toMatchObject({ verdict: "caution", findings: [{ code: "disk-image" }] });
    expect(await check("a.msi", text)).toMatchObject({ verdict: "caution", findings: [{ code: "program" }] });
  });
  test("sees through names that hide a program", async () => {
    expect(await check("invoice.pdf", ordinary)).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }], unchecked: [] });
    expect(await check("invoice.pdf.js", text)).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }] });
    expect((await check("invoice.pdf.exe", suspicious)).findings.map((f) => f.code)).toEqual(["disguised", "suspicious-program"]);
  });
});

describe("what could not be checked", () => {
  test("a model that does not load is not mistaken for a good result", async () => {
    expect(await check("a.exe", suspicious, { model: () => Promise.reject(new Error("404")) })).toMatchObject({ verdict: "caution", findings: [{ code: "program" }], unchecked: [{ reason: "no-model", path: ["a.exe"] }] });
  });
  test("programs that are too large or damaged", async () => {
    expect(await check("a.exe", concat(ordinary, new Uint8Array(31 << 20)))).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "too-large" }] });
    expect(await check("a.exe", suspicious.subarray(0, 110))).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "broken" }] });
  });
  test("other archives", async () => {
    for (const [name, data] of [["a.7z", ascii("7z\xbc\xaf\x27\x1c......")], ["a.rar", text], ["photo.jpg", ascii("Rar!\x1a\x07......")]] as const) {
      expect(await check(name, data)).toEqual({ verdict: "unchecked", findings: [], unchecked: [{ reason: "unsupported", path: [name], count: 1 }] });
    }
  });
  test("a ZIP that is cut, or only called one", async () => {
    expect(await check("a.zip", zip({ name: "a", data: noise(500) }).subarray(0, 300))).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "broken" }] });
    expect(await check("a.zip", text)).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "broken" }] });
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
    expect(await check("a.zip", zip({ name: "a.exe", data: suspicious, claims: { size: 5e8 } }))).toMatchObject({ findings: [{ code: "program" }], unchecked: [{ reason: "too-large" }] });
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
  test("does not unpack without end", async () => {
    // Twenty programs that unpack to 30 MB each. Together they go beyond the limit.
    const bomb: File = { name: "a.exe", data: concat(ordinary, new Uint8Array((30 << 20) - ordinary.length)) };
    const report = await check("a.zip", zip(...Array<File>(20).fill(bomb)), { timeout: 120_000 });
    expect(report).toMatchObject({ findings: [{ count: 17 }], unchecked: [{ reason: "too-large", path: ["a.zip"], count: 1 }] });
  }, 120_000);
  test("ends in time with what it has", async () => {
    const slow = async () => { await Bun.sleep(60); return model; };
    const report = await check("a.zip", zip({ name: "a.exe", data: suspicious }, { name: "b.exe", data: suspicious }), { timeout: 50, model: slow });
    expect(report).toMatchObject({ verdict: "threat", findings: [{ path: ["a.zip", "a.exe"], count: 1 }], unchecked: [{ reason: "timeout", path: ["a.zip", "b.exe"] }] });
  });
});
