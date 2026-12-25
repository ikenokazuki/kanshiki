import { describe, expect, test } from "bun:test";
import { constants as Z, deflateRawSync, inflateRawSync } from "node:zlib";
import { inflate } from "../src/inflate.ts";
import { ascii, concat, noise } from "./helpers/pe.ts";
import { bits } from "./helpers/zip.ts";

const pack = (b: Uint8Array, options: Parameters<typeof deflateRawSync>[1] = {}) => new Uint8Array(deflateRawSync(b, options));
const words = Uint8Array.from({ length: 70_000 }, (_, i) => 97 + (i * i >> 7) % 23);
/** Half of it repeats bytes from 4, 12, 28 ... bytes before, each distance half as often as the one before it. So the codes of the rare ones get long. */
const rare = noise(64_000);
for (let i = 1; i < 8000; i++) { const from = 8 * (i - (i & -i)) + 4; rare.copyWithin(8 * i, from, from + 4); }
/** Each needs another part of the format: nothing, one byte, long and short distances, the longest match, long codes, data that do not get smaller. */
const DATA = [new Uint8Array(), ascii("x"), ascii("abcabcabcabcabcabcabc"), new Uint8Array(100_000), words, concat(words.slice(0, 40_000), noise(3000), words.slice(0, 40_000)), rare, noise(200_000)];
const WAYS = [{ level: 0 }, { level: 1 }, { level: 9 }, { strategy: Z.Z_FIXED }, { strategy: Z.Z_HUFFMAN_ONLY }, { strategy: Z.Z_RLE }, { windowBits: 9, memLevel: 1 }];

describe("unpacks", () => {
  test("everything that zlib packs", () => {
    for (const data of DATA) for (const way of WAYS) {
      const packed = pack(data, way);
      expect(inflate(packed, 1e6)).toEqual({ data, end: "end", used: packed.length });
      expect(inflate(packed, data.length)).toEqual({ data, end: "end", used: packed.length });
    }
  });
  test("no matter what follows", () => {
    for (const data of DATA) for (const n of [1, 5000]) {
      const packed = pack(data);
      expect(inflate(concat(packed, noise(n)), 1e6)).toEqual({ data, end: "end", used: packed.length });
    }
  });
  test("no more than asked", () => {
    for (const data of DATA.slice(1)) for (const way of WAYS) for (const max of [0, data.length >> 1, data.length - 1]) expect(inflate(pack(data, way), max)).toMatchObject({ data: data.slice(0, max), end: "max" });
  });
});

describe("gives back what came before", () => {
  test("a cut, wherever it is", () => {
    for (const way of WAYS) {
      const data = concat(words.slice(0, 3000), noise(300)), packed = pack(data, way);
      for (let n = 0; n < packed.length; n++) {
        const { data: got, end } = inflate(packed.subarray(0, n), 1e6);
        expect(end).toBe("cut");
        expect(Buffer.compare(got, data.subarray(0, got.length))).toBe(0);
      }
    }
  });
  test("damage", () => {
    const first = pack(ascii("before ".repeat(8)), { finishFlush: Z.Z_SYNC_FLUSH }); // ends in the middle, at a full byte
    /** A block with codes of its own, of one bit each, for the values from `first` to `last` and for one distance. Only two lengths can be written: ONE, and a row of zeros. */
    const ONE: [number, number] = [0, 2], zeros = (n: number): [number, number][] => [[2, 2], [n - 11, 7]];
    const own = (first: number, last: number, distance: [number, number], ...data: [number, number][]) => bits([1, 1], [2, 2], [last - 256, 5], [0, 5], [14, 4], [0, 6], [2, 3], [0, 42], [2, 3],
      ...zeros(138), ...zeros(first - 138), ...Array<[number, number]>(last - first + 1).fill(ONE), distance, ...data, [0, 40]);
    expect(inflate(own(255, 256, ONE, [0, 1], [1, 1]), 9)).toMatchObject({ data: Uint8Array.of(255), end: "end" });
    const damaged: Record<string, Uint8Array> = {
      "a kind of block that does not exist": Uint8Array.of(7, 0, 0, 0),
      "a stored block with a wrong length": Uint8Array.of(1, 5, 0, 5, 0, 0, 0),
      "more codes than possible": Uint8Array.of(5, 0, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24),
      "more values than codes": own(254, 256, ONE, [0, 1]),
      "a repeated length without one before it": Uint8Array.of(4, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0),
      "a length that does not exist": bits([1, 1], [1, 2], [99, 8], [0, 40]),
      "a distance beyond the start": Uint8Array.of(3, 0x5e, 0, 0, 0, 0),
      "a length that has no code": own(255, 256, [3, 2], [1, 1]),
      "a value that has no code": own(256, 256, ONE, [1, 1]),
      "a distance that has no code": own(256, 257, ONE, [1, 1], [1, 1]),
    };
    for (const [what, b] of Object.entries(damaged)) {
      expect(() => inflateRawSync(concat(first, b))).toThrow();
      expect([what, inflate(concat(first, b), 1e6)]).toMatchObject([what, { end: "damage" }]);
      expect(new TextDecoder().decode(inflate(concat(first, b), 1e6).data)).toStartWith("before ");
    }
  });
  test("any changed bit gives what zlib gives, never a crash", () => {
    for (const way of WAYS) {
      const packed = pack(concat(words.slice(0, 300), words.slice(0, 200)), way);
      for (let bit = 0; bit < packed.length * 8; bit++) {
        const b = packed.slice();
        b[bit >> 3]! ^= 1 << (bit & 7);
        let expected: Uint8Array | null = null;
        try { expected = new Uint8Array(inflateRawSync(b)); } catch { /* zlib refuses it */ }
        const got = inflate(b, 1e6);
        if (expected) expect(got).toMatchObject({ data: expected, end: "end" });
      }
    }
  });
});
