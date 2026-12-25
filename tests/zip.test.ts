import { describe, expect, test } from "bun:test";
import { deflateRawSync } from "node:zlib";
import { openZip, Unreadable } from "../src/zip.ts";
import { ascii, concat, noise } from "./helpers/pe.ts";
import { bits, buildZip, type File, record, utf8 } from "./helpers/zip.ts";

const blob = (b: Uint8Array) => new Blob([b as Uint8Array<ArrayBuffer>]);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
async function open(zip: Uint8Array, budget = { entries: 100, bytes: 1e9 }) {
  const archive = await openZip(blob(zip), budget);
  return { archive, broken: archive.broken, more: archive.more, names: archive.entries.map((e) => e.names[0]), read: (i = 0, max = 1e6) => archive.entries[i]!.read(max) };
}
/** Reads everything. What was noticed only then counts too. */
async function readAll(zip: Uint8Array, max = 1e6) {
  const { archive } = await open(zip), contents: string[] = [];
  for (const e of archive.entries) {
    await e.read(3); // a scan reads the start first
    contents.push(text(await e.read(max)));
  }
  return { broken: archive.broken, entries: archive.entries.map((e, i) => ({ names: e.names, broken: e.broken, size: e.size, content: contents[i] })) };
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
  test("ordinary archives without calling them broken", async () => {
    const files: File[] = [{ name: "empty.txt" }, { name: "none", method: 0 }, ...TWO, ...[12, 16, 20, 24].map((sizesLater): File => ({ name: `${sizesLater}`, data: ascii("x"), sizesLater }))];
    const old = buildZip([{ name: "a", method: 0 }]); // .NET once wrote empty files as packed, without the two bytes that this takes
    old[8] = 8; old[31 + 10] = 8;
    expect((await readAll(old)).entries).toMatchObject([{ broken: false, content: "" }]);
    // Packed badly, data can become an eighth larger.
    const larger: File = { name: "larger", data: new Uint8Array(100_000).fill(200), packed: bits([3, 3], ...Array.from({ length: 100_000 }, (): [number, number] => [0b000100111, 9]), [0, 7]) };
    expect((await (await open(buildZip([larger]))).read(0, 99_999)).length).toBe(99_999);
    files.push(larger);
    for (const large of [false, true]) {
      const all = await readAll(buildZip(files, { large }));
      expect(all.broken).toBe(false);
      expect(all.entries.filter((e) => e.broken)).toEqual([]);
      expect(all.entries.map((e) => e.content)).toEqual(files.map((f) => text(f.data ?? new Uint8Array())));
    }
  });
  test("an empty archive", async () => { expect(await open(buildZip([]))).toMatchObject({ names: [], broken: false }); });
  test("an archive with a comment", async () => { expect(await open(buildZip(TWO, { comment: ascii("PK and more") }))).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false }); });
  test("an archive in the 64-bit format", async () => {
    const z = await open(buildZip(TWO, { large: true }));
    expect(z).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false });
    expect(text(await z.read(0))).toBe("stored");

    const b = buildZip(TWO, { large: true }), end = b.length - 42; // room for later versions of the format, behind the 64-bit end record
    expect(await open(concat(b.subarray(0, end), noise(10), b.subarray(end)))).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: false });
    // Only the numbers that are full stand in the additional field.
    const data = ascii("content"), extra = record([2, 1], [2, 8], [8, deflateRawSync(data).length]);
    expect((await readAll(buildZip([{ name: "a", data, claims: { listedPacked: 0xffffffff }, extra }]))).entries).toMatchObject([{ content: "content", size: 7, broken: false }]);
  });
  test("an archive behind other data, reported if its places do not count that data", async () => {
    for (const large of [false, true]) for (const before of [0, 500]) {
      const z = await open(concat(noise(500), buildZip(TWO, { before, large })));
      expect(z).toMatchObject({ names: ["a.txt", "folder/b.txt"], broken: !before });
      expect(text(await z.read(0))).toBe("stored");
    }
  });
  test("a directory whose first record is as long as the 64-bit end records", async () => {
    const zip = buildZip([{ name: "x".repeat(76 - 46 - 28) }, ...TWO], { large: true }), view = new DataView(zip.buffer), end = zip.length - 22;
    expect(await readAll(zip)).toMatchObject({ broken: false, entries: { length: 3 } });
    // Many tools write the numbers in the old end record, too. By them, the directory could begin with its second record.
    for (const [at, from, bytes] of [[8, 24, 2], [10, 32, 2], [12, 40, 4], [16, 48, 4]] as const) for (let i = 0; i < bytes; i++) view.setUint8(end + at + i, zip[end - 76 + from + i]!);
    expect(await readAll(zip)).toMatchObject({ broken: false, entries: { length: 3 } });
  });
  test("an archive followed by other data", async () => {
    expect(await readAll(concat(buildZip(TWO), noise(300)))).toMatchObject({ broken: false, entries: { length: 2 } });
  });
  test("an archive that ends with another archive", async () => {
    const large = buildZip(TWO, { large: true });
    for (const inner of [buildZip(TWO), large, concat(large.subarray(0, -42), noise(10), large.subarray(-42))]) { // 64-bit end records can be longer
      const z = await open(buildZip([{ name: "inner.zip", data: inner, method: 0 }]));
      expect(z).toMatchObject({ names: ["inner.zip"], broken: false });
      expect((await open(await z.read())).names).toEqual(["a.txt", "folder/b.txt"]);
    }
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
  test("holds little in memory when little is asked", async () => {
    let largest = 0;
    class Watched extends Blob { override slice(from = 0, to = this.size) { largest = Math.max(largest, Math.min(to, this.size) - from); return super.slice(from, to); } }
    for (const listedPacked of [undefined, 5]) {
      const { entries } = await openZip(new Watched([buildZip([{ name: "a", data: noise(5e6), claims: { listedPacked } }]) as Uint8Array<ArrayBuffer>]), { entries: 9, bytes: 1e9 });
      expect((await entries[0]!.read(4000)).length).toBe(4000);
    }
    expect(largest).toBeLessThan(500_000);
  });
  test("lists no more than asked", async () => {
    const twelve = buildZip(Array.from({ length: 12 }, (_, i) => ({ name: `${i}` }))), budget = { entries: 15, bytes: 100 };
    expect(await open(twelve, budget)).toMatchObject({ more: false, broken: false, names: { length: 12 } });
    const { archive, names, read } = await open(twelve, budget);
    await read(2);
    expect(archive).toMatchObject({ more: true, broken: false });
    expect(names).toEqual(["0", "1", "2"]);
  });
  test("unpacks no more than all archives together may", async () => {
    const z = await open(buildZip(TWO), { entries: 9, bytes: 500 });
    expect((await z.read(0)).length).toBe(6);
    expect((await z.read(1, 400)).length).toBe(400);
    expect(await reason(z.read(1))).toBe("too-large");
    expect(await reason(z.read(0))).toBe("too-large");
  });
});

describe("says why it cannot read", () => {
  test("encrypted entries, with their names", async () => {
    for (const file of [{ flags: 1 }, { flags: 1 | 64 | 8192 }, { flags: 1, method: 99 }, { flags: 1 | 8, sizesLater: 16 }]) {
      const { archive, names, read } = await open(buildZip([{ name: "a.pdf.exe", data: noise(100), ...file }]));
      expect(names).toEqual(["a.pdf.exe"]);
      expect(await reason(read())).toBe("encrypted");
      expect(archive).toMatchObject({ broken: false, entries: [{ broken: false }] });
    }
  });
  test("a way of packing of which some tools read only the lower half", async () => {
    for (const method of [0, 8]) {
      const packed = method ? new Uint8Array(deflateRawSync(ascii("content"))) : ascii("content"), odd: File = { name: "a", data: ascii("content"), packed, method: method + 0x700 };
      for (const files of [[odd], [{ ...odd, unlisted: true }, TWO[0]!]]) expect((await readAll(buildZip(files))).entries.map((e) => e.content)).toContain("content");
    }
  });
  test("packed in another way", async () => { expect(await reason((await open(buildZip([{ name: "a", data: noise(100), method: 14 }]))).read())).toBe("unsupported"); });
  test("an entry that is not where it should be", async () => {
    const zip = buildZip([{ name: "a", data: ascii("hello") }]);
    zip[0] = 0;
    expect(await reason((await open(zip)).read())).toBe("broken");
  });
});

describe("reads what it can, and marks as broken", () => {
  test("damaged contents", async () => {
    const zip = buildZip([{ name: "a", data: ascii("hello ".repeat(1000)) }]);
    zip.fill(0xff, 31, 40);
    expect((await readAll(zip)).entries).toMatchObject([{ broken: true }]);
  });
  test("contents that are cut off", async () => {
    const data = noise(200_000), zip = buildZip([{ name: "a", data }]);
    zip.fill(0xff, 100_000, 180_000);
    const { archive, read } = await open(zip), b = await read();
    expect(b.length).toBeGreaterThan(90_000);
    expect(b.slice(0, 90_000)).toEqual(data.slice(0, 90_000));
    expect(archive.entries[0]!.broken).toBe(true);
  });
  test("something behind the packed data that belongs to it by its size", async () => {
    for (const n of [1, 10, 5000]) for (const sizesLater of [0, 16]) {
      const packed = concat(new Uint8Array(deflateRawSync(ascii("content"))), noise(n));
      expect((await readAll(buildZip([{ name: "a", data: ascii("content"), packed, sizesLater }]))).entries).toMatchObject([{ broken: true, content: "content" }]);
    }
  });
  test("a wrong size, whichever of the two places states it", async () => {
    for (const method of [0, 8]) for (const claims of [{ size: 3 }, { size: 300 }, { size: 0 }, { listedSize: 3 }, { listedSize: 300 }, { localSize: 0 }, { localSize: 3 }]) {
      const { entries } = await readAll(buildZip([{ name: "a", data: ascii("content"), method, claims }]));
      expect(entries[0]!.broken).toBe(true);
      expect(entries.at(-1)!.content).toBe("content");
    }
    const { archive, read } = await open(buildZip([{ name: "a", data: noise(1000), claims: { size: 50 } }]));
    await read(0, 40);
    expect(archive.entries[0]!.broken).toBe(false); // not known yet
    await read(0, 51);
    expect(archive.entries[0]!.broken).toBe(true);
  });
  test("two descriptions of one entry, both of which it reads", async () => {
    for (const method of [0, 8]) for (const claims of [{ listedPacked: 100 }, { listedPacked: 5 }, { listedPacked: 0 }, { localMethod: 8 - method }, { localMethod: 14 }, { localFlags: 1 }]) {
      const zip = buildZip([{ name: "a", data: ascii("content"), method, claims }]), swapped = zip.slice(), listed = zip.length - 22 - 47;
      for (let i = 0; i < 22; i++) if (i < 4 || i > 11) { swapped[6 + i] = zip[listed + 8 + i]!; swapped[listed + 8 + i] = zip[6 + i]!; } // from the flags on, both have the same fields
      for (const b of [zip, swapped]) {
        const { archive } = await open(b), contents: string[] = [];
        for (const e of archive.entries) for (const max of [3, 1e6]) contents.push(await e.read(max).then(text, (e) => { if (e instanceof Unreadable) return e.reason; throw e; }));
        expect(archive.entries).toMatchObject([{ broken: true }, {}]);
        expect(contents).toContain("content");
      }
    }
  });
  test("two names for one entry", async () => {
    for (const localName of ["a.exe", "a.txt.exe", "a"]) expect((await readAll(buildZip([{ name: "a.txt", claims: { localName } }]))).entries).toMatchObject([{ names: ["a.txt", localName], broken: true }]);
  });
  test("a wrong number of entries, or a wrong size of the directory", async () => {
    for (const shape of [{ count: 1 }, { directorySize: 100 }, { directorySize: 1000 }]) expect(await open(buildZip(TWO, shape))).toMatchObject({ broken: true, names: ["a.txt", "folder/b.txt"] });
    for (const shape of [{ count: 1 }, { directorySize: 50 }]) expect(await open(concat(noise(60), buildZip([], shape)))).toMatchObject({ broken: true, names: [] });
  });
  test("no archive, or only the start of one", async () => {
    for (const b of [noise(5000), new Uint8Array()]) expect(await open(b)).toMatchObject({ broken: true, names: [] });
    for (const sizesLater of [0, 16]) for (const n of [1, 60, 200]) { // the directory and the end take 157 bytes
      const files = [...TWO, { name: "c", data: noise(5000) }].map((f) => ({ ...f, sizesLater: f.method === 0 ? 0 : sizesLater })), all = await readAll(buildZip(files).subarray(0, -n));
      expect(all).toMatchObject({ broken: true, entries: [{ content: "stored" }, { content: "packed ".repeat(100) }, { names: ["c"] }] });
    }
  });
  test("a directory that cannot be found, and what is in front of it", async () => {
    const zip = buildZip([{ name: "a" }]);
    zip[33] = 0;
    expect(await open(zip)).toMatchObject({ broken: true, names: ["a"] });
    expect(await readAll(concat(buildZip(TWO), zip))).toMatchObject({ broken: true, entries: [{ content: "stored" }, { names: ["folder/b.txt"] }, { names: ["a"] }] });
  });
  test("a wrong place of the directory", async () => {
    for (const directoryAt of [0, 1, 50, 1e6]) for (const before of [new Uint8Array(), buildZip([{ name: "c.txt" }])]) {
      const all = await readAll(concat(before, buildZip(TWO, { before: before.length, directoryAt })));
      expect(all).toMatchObject({ broken: true, entries: [{ names: ["a.txt"], content: "stored" }, { names: ["folder/b.txt"] }, { names: ["c.txt"] }].slice(0, before.length ? 3 : 2) });
    }
  });
  test("an entry of the directory that claims to be longer than it is", async () => {
    const zip = buildZip([{ name: "a.txt", data: ascii("content") }, { name: "b.txt", data: ascii("content") }]);
    for (const field of [28, 30, 32]) {
      const b = zip.slice(), last = b.length - 22 - 51;
      b[last + field + 1] = 9;
      expect(await readAll(b)).toMatchObject({ broken: true, entries: [{ content: "content" }, { content: "content" }] });
    }
  });
  test("a 64-bit end record that says something else, or is missing", async () => {
    for (const [at, value] of [[12, 1], [10, 50], [6, 7]] as const) {
      const b = buildZip(TWO, { large: true });
      new DataView(b.buffer).setUint16(b.length - at, value, true);
      if (at !== 12) new DataView(b.buffer).setUint16(b.length - at + 2, 0, true);
      expect(await open(b)).toMatchObject({ broken: true, names: ["a.txt", "folder/b.txt"] });
    }
    const b = buildZip(TWO), nowhere = concat(b.subarray(0, -22), record([4, 0x07064b50], [4, 0], [8, 5], [4, 1]), b.subarray(-22));
    expect(await open(nowhere)).toMatchObject({ broken: true, names: ["a.txt", "folder/b.txt"] });
  });
  test("an additional field that is cut off", async () => {
    for (const localExtra of [record([2, 1], [2, 16]), record([2, 1], [2, 4], [4, 7])]) {
      expect((await readAll(buildZip([{ name: "a", data: ascii("content"), claims: { localSize: 0xffffffff }, localExtra }]))).entries).toMatchObject([{ broken: true, content: "content" }]);
    }
    const zip = buildZip([{ name: "a", data: ascii("content"), claims: { listedSize: 0xffffffff }, extra: record([2, 1], [2, 16]) }]);
    zip[zip.length - 22 - 51 + 30] = 20; // the length of all additional fields: it goes beyond the directory
    expect(await readAll(zip)).toMatchObject({ broken: true, entries: [{ broken: true, content: "content" }] });
  });
  test("a name with a hidden end", async () => {
    expect((await readAll(buildZip([{ name: "a.exe\0.txt" }]))).entries).toMatchObject([{ names: ["a.exe", "a.exe\0.txt"], broken: true }]);
  });
  test("other names with another ending", async () => {
    const other = (name: string) => { const n = utf8(name); return concat(record([2, 0x7075], [2, n.length + 5], [1, 1], [4, 0]), n); };
    const names = async (file: File) => (await readAll(buildZip([file]))).entries[0]!;
    expect(await names({ name: "a.txt", extra: other("b.js") })).toMatchObject({ broken: true, names: ["a.txt", "b.js"] });
    expect(await names({ name: "a.txt", extra: concat(other("b.js"), other("c.txt")) })).toMatchObject({ broken: true, names: ["c.txt", "a.txt", "b.js"] });
    expect(await names({ name: "?.txt", extra: other("é.txt") })).toMatchObject({ broken: false, names: ["é.txt", "?.txt"] });
    expect(await names({ name: "a.txt", localExtra: other("b.js") })).toMatchObject({ broken: true, names: ["a.txt", "b.js"] });
    expect((await readAll(buildZip([{ name: "a.txt", extra: other("b.js").subarray(0, -1) }, { name: "c.txt" }]))).entries[0]).toMatchObject({ broken: false, names: ["a.txt"] });
  });
  test("an entry that the directory leaves out", async () => {
    for (const own of [0, 12, 16, 20, 24]) {
      const hidden: File[] = ["x", "y"].map((name) => ({ name, data: ascii(`hidden ${name}`), unlisted: true, sizesLater: own }));
      for (const sizesLater of [0, 12, 16, 20, 24]) for (const files of [[...hidden, ...TWO], [{ ...TWO[0]!, sizesLater }, ...hidden, TWO[1]!], [TWO[0]!, { ...TWO[1]!, sizesLater }, ...hidden]]) {
        const { broken, entries } = await readAll(buildZip(files));
        expect(broken).toBe(true);
        expect(entries.map((e) => e.content).sort()).toEqual(["hidden x", "hidden y", "packed ".repeat(100), "stored"]);
      }
    }
    // Something can stand in between, also something that only starts like an entry.
    const hidden = buildZip([{ name: "x", data: ascii("hidden"), unlisted: true }]).subarray(0, -22), end = buildZip(TWO).length - 22 - (46 + 5) - (46 + 12);
    for (const between of [noise(1), noise(15), noise(4094), noise(300_000), concat(noise(9), record([4, 0x04034b50]), noise(40)), record([4, 0x02014b50], [8, 0])]) {
      const zip = buildZip(TWO), behind = buildZip(TWO, { before: between.length + hidden.length, directoryAt: end + between.length + hidden.length });
      for (const b of [concat(zip.subarray(0, end), between, hidden, zip.subarray(end, -6), behind.subarray(-6)), concat(between, hidden, zip)]) {
        const all = await readAll(b);
        expect(all.broken).toBe(true);
        expect(all.entries.map((e) => e.content).sort()).toEqual(["hidden", "packed ".repeat(100), "stored"]);
      }
    }
    const other = await open(buildZip([TWO[0]!, { name: "x", data: noise(100), method: 14, unlisted: true }]));
    await other.read(0);
    expect(other.archive.entries).toMatchObject([{ names: ["a.txt"] }, { names: ["x"] }]);
    expect(await reason(other.read(1))).toBe("unsupported");
    const within = buildZip([{ name: "a", data: ascii("content"), packed: concat(new Uint8Array(deflateRawSync(ascii("content"))), hidden) }]);
    expect(await readAll(within)).toMatchObject({ broken: true, entries: [{ content: "content" }, { content: "hidden" }] });
    // What is no entry must not keep the others from being read.
    expect(await readAll(concat(buildZip([TWO[0]!]).subarray(0, -22 - 51), record([4, 0x04034b50], [8, 0])))).toMatchObject({ broken: true, entries: [{ content: "stored" }] });
    const piece = record([4, 0x04034b50], [8, 0], [8, 0], [4, 0], [2, 0], [2, 0xffff], [2, 0]);
    expect(await readAll(buildZip([{ name: "a", data: ascii("content"), packed: concat(new Uint8Array(deflateRawSync(ascii("content"))), piece) }]))).toMatchObject({ entries: [{ content: "content", broken: true }] });
    expect(await readAll(concat(piece, buildZip(TWO, { before: piece.length })))).toMatchObject({ broken: false, entries: { length: 2 } });
    // Also in an archive that stands in front of another.
    const both = await readAll(concat(buildZip([TWO[0]!, { name: "x", data: ascii("hidden"), unlisted: true }]), buildZip([{ name: "c.txt" }])));
    expect(both).toMatchObject({ broken: true, entries: [{ names: ["c.txt"] }, { content: "stored" }, { content: "hidden" }] });
  });
  test("an archive in front of another", async () => {
    for (const before of [0, 50]) expect(await readAll(concat(noise(before), buildZip(TWO), buildZip([{ name: "c.txt" }])))).toMatchObject({ broken: true, entries: [{ names: ["c.txt"] }, { names: ["a.txt"] }, { names: ["folder/b.txt"] }] });
    expect(await open(concat(buildZip(TWO), buildZip([{ name: "c.txt" }])), { entries: 2, bytes: 1 })).toMatchObject({ broken: true, more: true, names: ["c.txt", "a.txt"] });
    expect((await readAll(concat(...["a", "bb", "ccc", "dddd", "eeeee"].map((name) => buildZip([{ name }]))))).entries.map((e) => e.names[0]).sort()).toEqual(["a", "bb", "ccc", "dddd", "eeeee"]);
    // Programs that write archives contain an empty one, which hides nothing.
    expect(await open(concat(noise(500), buildZip([]), noise(500), buildZip(TWO, { before: 1022 })))).toMatchObject({ broken: false, names: ["a.txt", "folder/b.txt"] });
  });
  test("two directories, of which each tool sees another", async () => {
    // The stated place leads to the first archive, the end of the file to the second.
    const first = buildZip([{ name: "a.txt" }]), both = concat(first, buildZip([{ name: "b.exe" }]));
    new DataView(both.buffer).setUint32(both.length - 6, first.length - 22 - (46 + 5), true);
    expect(await open(both)).toMatchObject({ broken: true, names: ["b.exe", "a.txt"] });
  });
});

/** Tools differ in how they find the directory. Each way leads to another file here. */
describe("follows each way to a directory", () => {
  const script: File = { name: "x.js", data: ascii("hidden") }, at = 30 + 1 + 9, name = "s", method = 0;
  test("an end that is not the last, inside a file or not", async () => {
    const inner = buildZip([script], { before: at }), outer = buildZip([{ name, method, data: concat(noise(9), inner) }]);
    expect(await readAll(outer)).toMatchObject({ broken: true, entries: [{ names: ["s"] }, { names: ["x.js"], content: "hidden" }] });
    // Its comment is all that follows, and something is put in front of it. The directory alone knows the real name.
    const last = buildZip([{ name: "c.txt" }]), first = buildZip([{ ...script, claims: { localName: "x.txt" } }], { commentLength: last.length });
    expect(await readAll(concat(noise(9), first, last))).toMatchObject({ broken: true, entries: [{ names: ["c.txt"] }, { names: ["x.js", "x.txt"], content: "hidden" }] });
    expect((await readAll(concat(noise(9), first, last, noise(1)))).entries).toMatchObject([{ names: ["c.txt"] }, { names: ["x.txt"] }]);
  });
  test("an end that leads to the same directory, but says that everything lies further behind", async () => {
    const move = 60, inner = buildZip([script]).subarray(0, -22 - 47), last = buildZip([{ name, method, data: concat(noise(move - 31), inner) }]), at = last.length - 22;
    const first = record([4, 0x06054b50], [4, 0], [2, 1], [2, 1], [4, 47], [4, at - 47 - move], [2, 22 + 1]);
    expect(await readAll(concat(last.subarray(0, at), first, last.subarray(at), noise(1)))).toMatchObject({ broken: true, entries: [{ names: ["s"] }, { names: ["s", "x.js"] }, { content: "hidden" }] });
  });
  test("a 64-bit end that is not right in front", async () => {
    const inner = buildZip([script], { before: at, large: true }).subarray(0, -42), outer = buildZip([{ name, method, data: concat(noise(9), inner) }], { large: true });
    expect(await readAll(outer)).toMatchObject({ broken: false, entries: { length: 1 } });
    new DataView(outer.buffer).setBigUint64(outer.length - 22 - 12, BigInt(at + inner.length - 56), true);
    expect(await readAll(outer)).toMatchObject({ broken: true, entries: { length: 2 } });
    expect((await readAll(outer)).entries.map((e) => e.content)).toContain("hidden");
    outer[at + inner.length - 56] = 0; // some tools do not look at the signature
    expect(await readAll(outer)).toMatchObject({ broken: true, entries: { length: 1 } });
  });
  test("an old end that says something else than the 64-bit one", async () => {
    const first = buildZip([{ ...script, claims: { localName: "x.txt" } }]).subarray(0, -22), last = buildZip([{ name: "c.txt" }], { before: first.length, large: true }), view = new DataView(last.buffer);
    view.setUint32(last.length - 10, 50, true);
    view.setUint32(last.length - 6, first.length - 50, true);
    expect(await readAll(concat(first, last))).toMatchObject({ broken: true, entries: [{ names: ["c.txt"] }, { names: ["x.js", "x.txt"] }] });
  });
  test("directories that call an entry by different names", async () => {
    const one = buildZip([{ name: "x.js" }]), other = buildZip([{ name: "x.txt" }]), entry = one.length - 22 - 50, last = other.subarray(entry).slice();
    new DataView(last.buffer).setUint32(last.length - 6, one.length, true);
    expect(await readAll(concat(one, last))).toMatchObject({ broken: true, entries: [{ names: ["x.txt", "x.js"] }, { names: ["x.js"] }] });
  });
  test("many ends that lead to the same directory do not take long", async () => {
    const zip = buildZip(TWO), at = zip.length - 22, size = new DataView(zip.buffer).getUint32(at + 12, true), ends = Array.from({ length: 9 }, (_, i) => record([4, 0x06054b50], [4, 0], [2, 2], [2, 2], [4, size + 22 * i], [4, i], [2, 22 * (8 - i)]));
    expect(await open(concat(zip.subarray(0, at), ...ends), { entries: 10, bytes: 1 })).toMatchObject({ broken: true, more: true });
  });
  test("thousands of other names, or of headers inside a file, do not take long", async () => {
    const other = (i: number) => record([2, 0x7075], [2, 7], [1, 1], [4, 0], [2, i + 0x3030]), others = concat(...Array.from({ length: 5900 }, (_, i) => other(i % 80 + (i / 80 | 0) * 256)));
    expect((await readAll(buildZip(Array.from({ length: 3 }, () => ({ name: ".".repeat(65535), extra: others, claims: { localName: "a" } }))))).entries).toMatchObject([{ names: { length: 5902 } }, {}, {}]);
    const inside = concat(...Array.from({ length: 1900 }, (_, i) => concat(record([4, 0x04034b50], [8, 0], [8, 0], [4, 0], [2, 0], [2, (1900 - i) * 34 - 30], [2, others.length]), new Uint8Array(4))), others);
    expect(await readAll(buildZip([{ name: "a", data: concat(inside, inside), method: 0, flags: 8 }]), 1)).toMatchObject({ entries: { length: 1 } });
  });
  test("one that only a search would find is not followed, but reported", async () => {
    const large = buildZip([script], { large: true }).subarray(-98);
    for (const comment of [large.subarray(0, 56), large.subarray(56, 76)]) expect(await readAll(buildZip(TWO, { comment }))).toMatchObject({ broken: true, entries: { length: 2 } });
  });
  test("an entry behind the directory", async () => {
    expect(await readAll(buildZip(TWO, { comment: buildZip([script]).subarray(0, -22 - 50) }))).toMatchObject({ broken: true, entries: [{}, {}, { names: ["x.js"], content: "hidden" }] });
  });
  test("many archives in a row, and the end of the last one is cut", async () => {
    const one = buildZip([script]);
    expect(await readAll(concat(one, one, one.subarray(0, -2)))).toMatchObject({ broken: true, entries: [{ content: "hidden" }, { content: "hidden" }, { content: "hidden" }] });
  });
  test("places that count what stands in front, though the end does not", async () => {
    expect(await readAll(concat(noise(500), buildZip(TWO, { before: 500, directoryAt: 0 })))).toMatchObject({ broken: true, entries: [{ content: "stored" }, { size: 700 }] });
  });
  test("an entry that the one in front of it covers, for tools that read from front to back", async () => {
    const hidden = buildZip([{ ...script, unlisted: true }]).subarray(0, -22), no = record([4, 0x04034b50], [8, 0], [8, 0], [4, 0], [2, 0], [2, 0xffff], [2, 0]);
    const cover = (data: Uint8Array, method: number, sizesLater: number, next: Uint8Array) => {
      const packed = concat(buildZip([{ name, method, data, sizesLater, unlisted: true }]).subarray(31, -22), next);
      return buildZip([{ name, method, data, packed, claims: { listedPacked: packed.length, listedSize: method ? data.length : packed.length }, sizesLater: 16 }]);
    };
    for (const method of [0, 8]) for (const sizesLater of [12, 16, 20, 24]) {
      const z = await open(cover(noise(50_000), method, sizesLater, hidden));
      await z.read(0, 1000);
      expect(z.archive).toMatchObject({ broken: true, entries: [{ names: ["s"] }, { names: ["x.js"] }] });
      expect((await readAll(cover(noise(50_000), method, sizesLater, hidden))).entries.map((e) => e.names)).toEqual([["s"], ["x.js"]]);
      expect(await readAll(cover(noise(50_000), method, sizesLater, no))).toMatchObject({ entries: { length: 1 } });
    }
    expect((await readAll(cover(noise((4 << 20) - 16 - 2), 0, 16, hidden), 1000)).entries.map((e) => e.names)).toEqual([["s"], ["x.js"]]);
    expect((await readAll(buildZip([{ name, data: ascii("content"), sizesLater: 16, claims: { listedPacked: 1e9 } }]))).entries).toMatchObject([{ content: "content", broken: true }]);
    expect(await readAll(buildZip([{ name, method, data: ascii("four"), sizesLater: 16, claims: { listedSize: 60 } }, script]))).toMatchObject({ broken: true, entries: [{ size: 60 }, { names: ["x.js"] }] });
  });
  test("sizes that should not be there", async () => {
    const extra = record([2, 1], [2, 8], [8, 7]), data = ascii("content");
    expect((await readAll(buildZip([{ name, data, extra }]))).entries).toMatchObject([{ broken: true, content: "content" }]);
    expect((await readAll(buildZip([{ name, data, localExtra: extra }]))).entries).toMatchObject([{ broken: false, content: "content" }]);
    const claims = { listedPacked: 3, listedSize: 3 };
    expect(await readAll(buildZip([{ name, method, data, claims, sizesLater: 16 }]))).toMatchObject({ broken: true, entries: [{ content: "con" }] });
  });
});

test("any cut or damaged byte gives a result or a reason, never a crash", async () => {
  const zip = buildZip([...TWO, { name: "c", data: noise(300) }], { large: true });
  const everything = async (b: Uint8Array) => {
    const archive = await openZip(blob(b), { entries: 10, bytes: 1e5 });
    for (const e of archive.entries) await reason(e.read(5000));
  };
  for (let n = 0; n < zip.length; n++) await reason(everything(zip.subarray(0, n)));
  for (let at = 0; at < zip.length; at++) for (const value of [0, 0x7f, 0xff]) { const b = zip.slice(); b[at] = value; await reason(everything(b)); }
});
