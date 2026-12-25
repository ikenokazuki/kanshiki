/**
 * Unpacks deflate data (RFC 1951). Browsers can do this too. But when a single byte too many follows the packed data, some lose a part of what they
 * had unpacked: of 300 KB, Chromium 160 gave back 131 and Firefox 162 gave back 33. Tools that people use do not mind that byte, so it would be a
 * way to hide from the scan.
 */

export interface Inflated {
  data: Uint8Array;
  /** Why it stopped: the data ended by themselves, there was enough, the input was cut off, or it makes no sense. */
  end: "end" | "max" | "cut" | "damage";
  /** Bytes of the input that were needed, if the data ended by themselves. */
  used: number;
}

/** What each code of a length or a distance starts from, and how many bits are added to it. */
function ranges(first: number, count: number, group: number) {
  const from = new Uint16Array(count), bits = new Uint8Array(count);
  for (let i = 0; i < count; i++) { from[i] = first; bits[i] = Math.max(0, (i >> group) - 1); first += 1 << bits[i]!; }
  return { from, bits };
}
const LENGTHS = ranges(3, 29, 2), DISTANCES = ranges(1, 30, 1);
LENGTHS.from[28] = 258; LENGTHS.bits[28] = 0;
const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/** The symbols in the order of their codes, and how many codes there are of each length. */
interface Codes {
  symbols: Uint16Array; counts: Uint16Array;
  /** For the next bits of the data: symbol * 16 + length of its code, or 0 if the code is longer than SHORT or does not exist. */
  short: Uint16Array;
}
const SHORT = 10;

/** Null if there are more codes than possible. */
function codesOf(lengths: Uint8Array): Codes | null {
  const counts = new Uint16Array(16), places = new Uint16Array(17), symbols = new Uint16Array(lengths.length);
  for (let i = 0; i < lengths.length; i++) counts[lengths[i]!]!++; // counting this way is much faster than `for of`, and a hostile file can hold many tables
  let free = 1, longest = 1;
  for (let l = 1; l < 16; l++) {
    free = free * 2 - counts[l]!;
    if (free < 0) return null;
    if (counts[l]) longest = l;
    places[l + 1] = places[l]! + counts[l]!;
  }
  for (let i = 0; i < lengths.length; i++) if (lengths[i]) symbols[places[lengths[i]!]!++] = i;
  const short = new Uint16Array(1 << Math.min(longest, SHORT));
  for (let l = 1, i = 0, code = 0; l <= SHORT; l++, code <<= 1) for (const next = i + counts[l]!; i < next; i++, code++) {
    let reversed = 0;
    for (let k = 0; k < l; k++) reversed = reversed << 1 | code >> k & 1;
    for (let k = reversed; k < short.length; k += 1 << l) short[k] = symbols[i]! << 4 | l;
  }
  return { symbols, counts, short };
}
const FIXED = [codesOf(Uint8Array.from({ length: 288 }, (_, i) => i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))!, codesOf(new Uint8Array(32).fill(5))!] as const;

/** Like `short`, but slower and for codes of any length. */
function find({ symbols, counts }: Codes, bits: number): number {
  for (let l = 1, code = 0, first = 0, i = 0; l < 16; l++, code <<= 1) { // first: of the codes with this length
    code |= bits & 1; bits >>= 1;
    if (code - first < counts[l]!) return symbols[i + code - first]! << 4 | l;
    i += counts[l]!;
    first = first + counts[l]! << 1;
  }
  return 0;
}

/** `p` counts the bits of `b` that are done, `n` the bytes of `out`. */
interface State { b: Uint8Array; p: number; out: Uint8Array; n: number; max: number }

/** At least 17 bits from p on. Beyond the end they are 0. */
const peek = (b: Uint8Array, p: number) => (b[p >> 3]! | b[(p >> 3) + 1]! << 8 | b[(p >> 3) + 2]! << 16) >> (p & 7);
const take = (s: State, count: number) => { const x = peek(s.b, s.p) & (1 << count) - 1; s.p += count; return x; };

function makeRoom(s: State, count: number): void {
  if (s.n + count <= s.out.length) return;
  const larger = new Uint8Array(Math.min(s.max, Math.max(s.out.length * 2, s.n + count)));
  larger.set(s.out.subarray(0, s.n));
  s.out = larger;
}

/** Unpacks up to `max` bytes. What came before damage is given back, and what follows the end is ignored. */
export function inflate(b: Uint8Array, max: number): Inflated {
  const s: State = { b, p: 0, out: new Uint8Array(Math.min(max, b.length * 4 + 1024)), n: 0, max };
  let last = 0, end: Inflated["end"] | null = null;
  while (!last && !end) {
    last = take(s, 1);
    const type = take(s, 2);
    end = type === 0 ? copyStored(s) : type === 3 ? "damage" : unpackCoded(s, type === 1 ? FIXED : readCodes(s));
  }
  if (end === "damage" && s.p + 15 > b.length * 8) end = "cut"; // so close to the end, only the rest may be missing
  return { data: s.out.subarray(0, s.n), end: end ?? "end", used: (s.p + 7) >> 3 };
}

// Each of these does one block. If the data cannot go on, they say why.

function copyStored(s: State): Inflated["end"] | null {
  const { b, n, max } = s, at = (s.p + 7) >> 3, length = b[at]! | b[at + 1]! << 8;
  if (at + 4 > b.length) return "cut";
  if ((length ^ (b[at + 2]! | b[at + 3]! << 8)) !== 0xffff) return "damage";
  const piece = b.subarray(at + 4, at + 4 + Math.min(length, max - n));
  makeRoom(s, piece.length);
  s.out.set(piece, n);
  s.n += piece.length;
  s.p = (at + 4 + length) * 8;
  return piece.length === length ? null : s.n === max ? "max" : "cut";
}

function readCodes(s: State): readonly [Codes, Codes] | null {
  const symbolCount = take(s, 5) + 257, distanceCount = take(s, 5) + 1, count = take(s, 4) + 4, small = new Uint8Array(19);
  for (let i = 0; i < count; i++) small[ORDER[i]!] = take(s, 3);
  const codes = codesOf(small), lengths = new Uint8Array(symbolCount + distanceCount);
  if (!codes) return null;
  for (let i = 0; i < lengths.length; ) {
    const code = find(codes, peek(s.b, s.p)), symbol = code >> 4;
    s.p += code & 15;
    if (!code || symbol === 16 && !i) return null;
    if (symbol < 16) lengths[i++] = symbol;
    else {
      const value = symbol === 16 ? lengths[i - 1]! : 0, times = symbol === 16 ? take(s, 2) + 3 : symbol === 17 ? take(s, 3) + 3 : take(s, 7) + 11;
      lengths.fill(value, i, i += times);
    }
  }
  const symbols = codesOf(lengths.subarray(0, symbolCount)), distances = codesOf(lengths.subarray(symbolCount));
  return symbols && distances && [symbols, distances];
}

function unpackCoded(s: State, codes: readonly [Codes, Codes] | null): Inflated["end"] | null {
  if (!codes) return "damage";
  const [symbols, distances] = codes, symbolMask = symbols.short.length - 1, distanceMask = distances.short.length - 1, { b, max } = s, bits = b.length * 8;
  let { p, out, n } = s, end: Inflated["end"] | null = null; // as variables of this function, these are twice as fast
  while (!end) {
    let next = peek(b, p);
    const code = symbols.short[next & symbolMask]! || find(symbols, next), symbol = code >> 4;
    if (p + (code & 15) > bits) { end = "cut"; break; }
    if (!code || symbol > 285) { end = "damage"; break; }
    if (n === max && symbol !== 256) { end = "max"; break; }
    p += code & 15;
    if (symbol === 256) break;
    if (symbol < 256) {
      if (n === out.length) { s.n = n; makeRoom(s, 1); out = s.out; }
      out[n++] = symbol;
      continue;
    }
    const lengthBits = LENGTHS.bits[symbol - 257]!, length = LENGTHS.from[symbol - 257]! + (peek(b, p) & (1 << lengthBits) - 1);
    next = peek(b, p += lengthBits);
    const distanceCode = distances.short[next & distanceMask]! || find(distances, next), distance = distanceCode >> 4;
    if (!distanceCode || distance > 29) { end = "damage"; break; }
    p += distanceCode & 15;
    const distanceBits = DISTANCES.bits[distance]!, from = n - DISTANCES.from[distance]! - (peek(b, p) & (1 << distanceBits) - 1);
    p += distanceBits;
    if (p > bits) { end = "cut"; break; }
    if (from < 0) { end = "damage"; break; }
    const to = Math.min(max, n + length);
    if (to < n + length) end = "max";
    if (to > out.length) { s.n = n; makeRoom(s, to - n); out = s.out; }
    for (let i = from; n < to; ) out[n++] = out[i++]!;
  }
  s.p = p; s.n = n;
  return end;
}
