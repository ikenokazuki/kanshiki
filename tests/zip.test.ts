import { describe, expect, test } from "bun:test";
import { readDirectory, unpack, Unreadable } from "../src/zip.ts";
import { ascii, concat, noise } from "./helpers/pe.ts";
import { buildZip, type File, record, utf8 } from "./helpers/zip.ts";

const blob = (b: Uint8Array) => new Blob([b as Uint8Array<ArrayBuffer>]);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
async function open(zip: Uint8Array, max = 100) {
  const file = blob(zip), directory = (await readDirectory(file, max))!;
  return { ...directory, names: directory.entries.map((e) => e.name), read: (i = 0, limit = 1e6) => unpack(file, directory.entries[i]!, limit) };
}
const reason = (p: Promise<unknown>) => p.then(() => "read", (e) => { if (e instanceof Unreadable) return e.reason; throw e; });
const TWO: File[] = [{ name: "a.txt", data: ascii("stored"), method: 0 }, { name: "folder/b.txt", data: ascii("packed ".repeat(100)) }];

describe("reads", () => {
  test("stored and packed entries", async () => {
    const z = await open(buildZip(TWO));
    expect(z).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false, more: false });
    expect(text(await z.read(0))).toBe("stored");
    expect(text(await z.read(1))).toBe("packed ".repeat(100));
  });
  test("an empty archive", async () => { expect(await open(buildZip([]))).toMatchObject({ names: [], broken: false }); });
  test("an archive with a comment", async () => { expect(await open(buildZip(TWO, { comment: "PK and more" }))).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false }); });
  test("an archive in the 64-bit format", async () => {
    const z = await open(buildZip(TWO, { large: true }));
    expect(z).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false });
    expect(text(await z.read(0))).toBe("stored");
  });
  test("an archive behind other data, whether or not its places count that data", async () => {
    for (const large of [false, true]) for (const before of [0, 500]) {
      const z = await open(concat(noise(500), buildZip(TWO, { before, large })));
      expect(z).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false });
      expect(text(await z.read(0))).toBe("stored");
    }
  });
  test("an archive followed by other data", async () => { expect((await open(concat(buildZip(TWO), noise(300)))).names).toEqual(["a.txt", "folder/b.txt"]); });
  test("an archive that ends with another archive", async () => {
    const z = await open(buildZip([{ name: "inner.zip", data: buildZip(TWO), method: 0 }]));
    expect(z).toMatchObject({ names: ["inner.zip"], broken: false });
    expect((await open(await z.read())).names).toEqual(["a.txt", "folder/b.txt"]);
  });
  test("names in UTF-8, in Shift_JIS, and in anything else up to the ending", async () => {
    const shiftJis = Uint8Array.of(0x90, 0xbf, 0x8b, 0x81, 0x8f, 0x91, 0x2e, 0x65, 0x78, 0x65);
    const z = await open(buildZip([{ name: "請求書.exe" }, { name: shiftJis }, { name: concat(Uint8Array.of(0xfd, 0xfe, 0xff), ascii(".exe")) }]));
    expect(z.names.slice(0, 2)).toEqual(["請求書.exe", "請求書.exe"]);
    expect(z.names[2]).toEndWith(".exe");
  });
});

describe("limits", () => {
  test("unpacks no more than asked, whatever is inside", async () => {
    const z = await open(buildZip([{ name: "bomb", data: new Uint8Array(50e6) }, { name: "liar", data: new Uint8Array(50e6), claims: { size: 10 } }]));
    expect((await z.read(0, 40_000)).length).toBe(40_000);
    expect((await z.read(1, 40_000)).length).toBe(40_000);
  });
  test("lists no more than asked", async () => {
    expect(await open(buildZip(Array.from({ length: 12 }, (_, i) => ({ name: `${i}` }))), 10)).toMatchObject({ more: true, names: Array.from({ length: 10 }, (_, i) => `${i}`) });
  });
});

describe("says why it cannot read", () => {
  test("no archive", async () => {
    expect(await readDirectory(blob(noise(5000)), 10)).toBeNull();
    expect(await readDirectory(blob(new Uint8Array()), 10)).toBeNull();
  });
  test("encrypted entries, with their names", async () => {
    for (const file of [{ flags: 1 }, { flags: 1 | 64 }, { flags: 8192 }, { method: 99 }]) {
      const z = await open(buildZip([{ name: "a.pdf.exe", data: noise(100), ...file }]));
      expect(z.names).toEqual(["a.pdf.exe"]);
      expect(await reason(z.read())).toBe("encrypted");
    }
  });
  test("packed in another way", async () => { expect(await reason((await open(buildZip([{ name: "a", data: noise(100), method: 14 }]))).read())).toBe("unsupported"); });
  test("damaged contents", async () => {
    const zip = buildZip([{ name: "a", data: ascii("hello ".repeat(1000)) }]);
    zip.fill(0xff, 31, 40);
    expect(await reason((await open(zip)).read())).toBe("broken");
  });
  test("two names for one entry", async () => { expect(await reason((await open(buildZip([{ name: "a.txt", claims: { localName: "a.exe" } }]))).read())).toBe("broken"); });
  test("a wrong number of entries", async () => { expect(await open(buildZip(TWO, { count: 1 }))).toMatchObject({ broken: true, names: ["a.txt", "folder/b.txt"] }); });
  test("a name with a hidden end", async () => { expect(await open(buildZip([{ name: "a.exe\0.txt" }]))).toMatchObject({ broken: true, names: ["a.exe"] }); });
  test("a second name with another ending", async () => {
    const second = (name: string) => { const n = utf8(name); return concat(record([2, 0x7075], [2, n.length + 5], [1, 1], [4, 0]), n); };
    expect(await open(buildZip([{ name: "a.txt", extra: second("b.js") }]))).toMatchObject({ broken: true, names: ["b.js"] });
    expect(await open(buildZip([{ name: "?.txt", extra: second("é.txt") }]))).toMatchObject({ broken: false, names: ["é.txt"] });
  });
  test("two directories, of which each tool sees another", async () => {
    // The stated place leads to the first archive, the end of the file to the second.
    const first = buildZip([{ name: "innocent.txt" }]), second = buildZip([{ name: "x.js" }, { name: "y.js" }]);
    const both = concat(first, second);
    new DataView(both.buffer).setUint32(both.length - 6, first.length - 22 - (46 + 12), true);
    expect((await open(both)).broken).toBe(true);
  });
});

test("any cut or damaged byte gives a result or a reason, never a crash", async () => {
  const zip = buildZip([...TWO, { name: "c", data: noise(300) }], { large: true });
  const everything = async (b: Uint8Array) => {
    const file = blob(b), d = await readDirectory(file, 10);
    for (const e of d?.entries ?? []) await reason(unpack(file, e, 5000));
  };
  for (let n = 0; n < zip.length; n++) await reason(everything(zip.subarray(0, n)));
  for (let at = 0; at < zip.length; at++) for (const value of [0, 0x7f, 0xff]) { const b = zip.slice(); b[at] = value; await reason(everything(b)); }
});
