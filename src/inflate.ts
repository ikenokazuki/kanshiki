/**
 * Unpacks deflate data (RFC 1951). Browsers can do this too. But when a single byte too many follows the packed data, some lose a part of what they
 * had unpacked: of 300 KB, Chromium 160 gave back 131 and Firefox 162 gave back 33. Tools that people use do not mind that byte, so it would be a
 * way to hide from the scan.
 */

/** The first value of each code and the number of bits that are added to it, as the format groups them. */
function ranges(first: number, count: number, group: number): [first: number, bits: number][] {
  return Array.from({ length: count }, (_, i) => {
    const bits = Math.max(0, (i >> group) - 1), from = first;
    first += 1 << bits;
    return [from, bits];
  });
}
const LENGTHS = [...ranges(3, 28, 2), [258, 0] as [number, number]], DISTANCES = ranges(1, 30, 1);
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

/** Like `short`, for codes of any length. */
function find({ symbols, counts, short }: Codes, bits: number): number {
  const entry = short[bits & short.length - 1]!;
  if (entry) return entry;
  for (let l = 1, code = 0, first = 0, i = 0; l < 16; l++, code <<= 1) { // first: of the codes with this length
    code |= bits & 1; bits >>= 1;
    if (code - first < counts[l]!) return symbols[i + code - first]! << 4 | l;
    i += counts[l]!;
    first = first + counts[l]! << 1;
  }
  return 0;
}
const FIXED = [codesOf(Uint8Array.from({ length: 288 }, (_, i) => i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))!, codesOf(new Uint8Array(32).fill(5))!] as const;

export interface Inflated {
  data: Uint8Array;
  /** Why it stopped: the data ended by themselves, there was enough, the input was cut off, or it makes no sense. */
  end: "end" | "max" | "cut" | "damage";
  /** Bytes of the input that were needed. */
  used: number;
}

/** Unpacks up to `max` bytes. What came before damage is given back, and what follows the end is ignored. */
export function inflate(b: Uint8Array, max: number): Inflated {
  let out = new Uint8Array(Math.min(max, b.length * 4 + 1024)), n = 0, p = 0; // p counts bits
  const bits = b.length * 8;
  // Close to the end of the input, what makes no sense may only be cut off.
  const stop = (end: Inflated["end"]): Inflated => ({ data: out.subarray(0, n), end: end === "damage" && p + 15 > bits ? "cut" : end, used: (p + 7) >> 3 });
  /** At least 17 bits from p on. Beyond the end they are 0. */
  const peek = () => (b[p >> 3]! | b[(p >> 3) + 1]! << 8 | b[(p >> 3) + 2]! << 16) >> (p & 7);
  const take = (count: number) => { const x = peek() & (1 << count) - 1; p += count; return x; };
  const reserve = (count: number) => {
    if (n + count <= out.length) return;
    const larger = new Uint8Array(Math.min(max, Math.max(out.length * 2, n + count)));
    larger.set(out.subarray(0, n));
    out = larger;
  };

  for (let last = 0; !last; ) {
    last = take(1);
    const type = take(2);
    if (type === 3) return stop("damage");
    if (type === 0) {
      const at = (p + 7) >> 3, length = b[at]! | b[at + 1]! << 8;
      if (at + 4 > b.length) return stop("cut");
      if ((length ^ (b[at + 2]! | b[at + 3]! << 8)) !== 0xffff) return stop("damage");
      const piece = b.subarray(at + 4, at + 4 + Math.min(length, max - n));
      reserve(piece.length);
      out.set(piece, n);
      n += piece.length;
      if (piece.length < length) return stop(n === max ? "max" : "cut");
      p = (at + 4 + length) * 8;
      continue;
    }

    let [symbols, distances]: readonly [Codes | null, Codes | null] = FIXED;
    if (type === 2) {
      const symbolCount = take(5) + 257, distanceCount = take(5) + 1, count = take(4) + 4, small = new Uint8Array(19);
      for (let i = 0; i < count; i++) small[ORDER[i]!] = take(3);
      const codes = codesOf(small), lengths = new Uint8Array(symbolCount + distanceCount);
      if (!codes) return stop("damage");
      for (let i = 0; i < lengths.length; ) {
        const code = find(codes, peek()), symbol = code >> 4;
        p += code & 15;
        if (!code || symbol === 16 && !i) return stop("damage");
        if (symbol < 16) lengths[i++] = symbol;
        else {
          const value = symbol === 16 ? lengths[i - 1]! : 0, times = symbol === 16 ? take(2) + 3 : symbol === 17 ? take(3) + 3 : take(7) + 11;
          lengths.fill(value, i, i += times);
        }
      }
      symbols = codesOf(lengths.subarray(0, symbolCount));
      distances = codesOf(lengths.subarray(symbolCount));
    }
    if (!symbols || !distances) return stop("damage");

    for (;;) {
      const code = find(symbols, peek()), symbol = code >> 4;
      if (p + (code & 15) > bits) return stop("cut");
      if (!code || symbol > 285) return stop("damage");
      if (n === max && symbol !== 256) return stop("max");
      p += code & 15;
      if (symbol < 256) {
        if (n === out.length) reserve(1);
        out[n++] = symbol;
        continue;
      }
      if (symbol === 256) break;
      const [shortest, lengthBits] = LENGTHS[symbol - 257]!, length = shortest + take(lengthBits);
      const distanceCode = find(distances, peek());
      p += distanceCode & 15;
      const range = DISTANCES[distanceCode >> 4];
      if (!distanceCode || !range) return stop("damage");
      const from = n - range[0] - take(range[1]);
      if (p > bits) return stop("cut");
      if (from < 0) return stop("damage");
      const to = Math.min(max, n + length), all = to === n + length;
      reserve(to - n);
      for (let i = from; n < to; ) out[n++] = out[i++]!;
      if (!all) return stop("max");
    }
  }
  return stop("end");
}
