/**
 * Reads a Windows program as plain bytes, never running it, and returns the numbers the model judges.
 *
 * The model was trained on EMBER2024, which publishes such numbers instead of the programs. They only mean something when they are
 * computed exactly like there, so this follows its reference code (and pefile, which that uses) down to how they give up on broken files.
 * The vector keeps EMBER2024's layout. Parts the model does not use stay zero.
 */
import tables from "./tables.json" with { type: "json" };

export const VECTOR_LENGTH = 2568;
const AT = { size: 0, entropy: 1, strings: 519, header: 696, sections: 770, imports: 994, directories: 2405 };

type Vector = Float64Array;
const utf8 = new TextEncoder(), latin1 = new TextDecoder("latin1"), utf8Name = new TextDecoder("utf-8", { ignoreBOM: true });

// ---- Names become numbers by hashing (MurmurHash3, as scikit-learn's FeatureHasher does) ----

function murmur3(text: string): number {
  const b = utf8.encode(text), n = b.length;
  const mix = (k: number) => { k = Math.imul(k, 0xcc9e2d51); k = k << 15 | k >>> 17; return Math.imul(k, 0x1b873593); };
  let h = 0, i = 0;
  for (; i + 4 <= n; i += 4) {
    h ^= mix(b[i]! | b[i + 1]! << 8 | b[i + 2]! << 16 | b[i + 3]! << 24);
    h = h << 13 | h >>> 19; h = Math.imul(h, 5) + 0xe6546b64 | 0;
  }
  if (n & 3) {
    let k = b[i]!;
    if ((n & 3) > 1) k |= b[i + 1]! << 8;
    if ((n & 3) > 2) k |= b[i + 2]! << 16;
    h ^= mix(k);
  }
  h ^= n; h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35);
  return h ^ h >>> 16;
}

function addHashed(v: Vector, at: number, buckets: number, name: string, value: number, signed: boolean): void {
  if (!value) return;
  const h = murmur3(name);
  const bucket = h === -2147483648 ? (2147483647 - (buckets - 1)) % buckets : Math.abs(h) % buckets;
  v[at + bucket]! += signed && h < 0 ? -value : value;
}

// ---- Entropy ----

function entropy(counts: ArrayLike<number>): number {
  let total = 0, h = 0;
  for (let i = 0; i < counts.length; i++) total += counts[i]!;
  if (!total) return 0;
  for (let i = 0; i < counts.length; i++) if (counts[i]) h -= counts[i]! / total * Math.log2(counts[i]! / total);
  return h;
}

function byteEntropy(b: Uint8Array, start: number, end: number): number {
  const counts = new Uint32Array(256);
  for (let i = Math.max(0, start), e = Math.min(end, b.length); i < e; i++) counts[b[i]!]!++;
  return entropy(counts);
}

// ---- Readable strings, and telling words inside them ----

const isWordByte = (c: number) => c >= 48 && c <= 57 || c >= 65 && c <= 90 || c >= 97 && c <= 122 || c === 95;
const URL_BYTES = new Set(utf8.encode("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:?#[]@!$&'()*+,;="));

interface Word {
  text: Uint8Array;
  id: number;
  anyCase: boolean;
  /** What the reference's regular expression asks for around the word. `from` and `to` bound the string it stands in. */
  fits?: (b: Uint8Array, at: number, end: number, from: number, to: number) => boolean;
}
const WORDS = tables.words as [name: string, pattern: string, anyCase: boolean][];
const wordId = (name: string) => WORDS.findIndex(([n]) => n === name);
const startsWord: Word["fits"] = (b, at, _end, from) => at === from || !isWordByte(b[at - 1]!);
const VOCABULARY: Word[] = [
  ...WORDS.flatMap(([, pattern, anyCase], id) => /^[A-Za-z0-9 \/:<!\-]+$/.test(pattern) ? [{ text: utf8.encode(pattern), id, anyCase }] : []),
  { text: utf8.encode("click"), id: wordId(".click("), anyCase: true, fits: (_b, at, _end, from) => at > from },
  ...["http://", "https://", "ftp://"].map((u): Word => ({
    text: utf8.encode(u), id: wordId("url"), anyCase: false, fits: (b, at, end, from, to) => startsWord(b, at, end, from, to) && end < to && URL_BYTES.has(b[end]!),
  })),
  { text: utf8.encode("C:/"), id: wordId("file_path"), anyCase: false, fits: startsWord },
  ...["KHEY_", "KHLM", "HKCU"].map((k): Word => ({ text: utf8.encode(k), id: wordId("registry_key"), anyCase: false, fits: startsWord })),
];
const lower = (c: number) => c >= 65 && c <= 90 ? c + 32 : c;

/** One automaton that finds every word in a single pass (Aho-Corasick), ignoring case. */
const { next, found } = (() => {
  const go = [new Int32Array(128).fill(-1)], hits: Word[][] = [[]], fail = [0];
  for (const word of VOCABULARY) {
    let s = 0;
    for (const byte of word.text) {
      const c = lower(byte);
      if (go[s]![c]! < 0) { go[s]![c] = go.length; go.push(new Int32Array(128).fill(-1)); hits.push([]); fail.push(0); }
      s = go[s]![c]!;
    }
    hits[s]!.push(word);
  }
  const queue: number[] = [];
  for (let c = 0; c < 128; c++) if (go[0]![c]! < 0) go[0]![c] = 0; else queue.push(go[0]![c]!);
  for (const s of queue) { // grows while it is walked
    hits[s]!.push(...hits[fail[s]!]!);
    for (let c = 0; c < 128; c++) {
      const t = go[s]![c]!, back = go[fail[s]!]![c]!;
      if (t < 0) go[s]![c] = back; else { fail[t] = back; queue.push(t); }
    }
  }
  const flat = new Uint16Array(go.length * 128);
  go.forEach((row, s) => flat.set(row, s * 128));
  return { next: flat, found: hits.map((h) => h.length ? h : null) };
})();
const LOWER = Uint8Array.from({ length: 128 }, (_, c) => lower(c));

const IPV4 = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/;
const IPV6 = /\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b/;
const MAC = /\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b/;
const WALLET = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/;
const BASE64_ALPHABET = /ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+\//;
const ID = { ipv4: wordId("ipv4_addr"), ipv6: wordId("ipv6_addr"), mac: wordId("mac_addr"), email: wordId("email_addr"), wallet: wordId("btc_wallet"), base64: wordId("base64string") };
const MIN_STRING = 5;

function strings(b: Uint8Array, v: Vector): void {
  const letters = new Float64Array(96), words = new Float64Array(WORDS.length), lastSeen = new Int32Array(WORDS.length);
  let count = 0, bytes = 0, from = -1;
  for (let i = 0; i <= b.length; i++) {
    const c = i < b.length ? b[i]! : 0;
    if (c >= 32 && c < 128) { if (from < 0) from = i; continue; }
    if (from >= 0 && i - from >= MIN_STRING) {
      count++; bytes += i - from;
      let s = 0, dots = 0, colons = 0, dashes = 0;
      for (let j = from; j < i; j++) {
        const x = b[j]!;
        letters[x - 32]!++;
        if (x === 46) dots++; else if (x === 58) colons++; else if (x === 45) dashes++;
        s = next[s * 128 + LOWER[x]!]!;
        const hits = found[s];
        if (hits) for (const w of hits) if (lastSeen[w.id] !== count) { // each word counts once per string
          const end = j + 1, at = end - w.text.length;
          if (!w.anyCase && !w.text.every((y, k) => b[at + k] === y)) continue;
          if (w.fits && !w.fits(b, at, end, from, i)) continue;
          lastSeen[w.id] = count; words[w.id]!++;
        }
      }
      // The slow expressions run only on strings that have what they need.
      if (dots >= 3 || colons >= 2 || colons + dashes >= 5 || i - from >= 26) {
        const text = latin1.decode(b.subarray(from, i));
        if (dots >= 3 && IPV4.test(text)) words[ID.ipv4]!++;
        if (colons >= 2 && IPV6.test(text)) words[ID.ipv6]!++;
        if (colons + dashes >= 5 && MAC.test(text)) { words[ID.mac]!++; words[ID.email]!++; } // the reference uses one expression for both
        if (i - from >= 26 && WALLET.test(text)) words[ID.wallet]!++;
        if (i - from >= 63 && BASE64_ALPHABET.test(text)) words[ID.base64]!++;
      }
    }
    from = -1;
  }
  const at = AT.strings;
  v[at] = count; v[at + 1] = count ? bytes / count : 0; v[at + 2] = bytes;
  for (let i = 0; i < 96; i++) v[at + 3 + i] = letters[i]! / (bytes || 1);
  v[at + 99] = entropy(letters);
  v.set(words, at + 100);
}

// ---- The structure of the program ----

interface Section {
  name: string; flags: number;
  virtualSize: number; virtualAddress: number; rawSize: number; rawAddress: number;
  /** Where it starts in the file and in memory after rounding, and where it ends in memory. */
  fileStart: number; start: number; end: number;
}
interface Program {
  b: Uint8Array;
  wide: boolean;
  header: number[];
  entry: number; imageSize: number;
  directories: { address: number; size: number }[];
  sections: Section[];
  /** Where data behind the last part of the program begins, or -1. */
  overlay: number;
  u32: (at: number) => number;
  /** Turns an address in memory into a position in the file, or -1. */
  offset: (address: number) => number;
  /** The file range that holds `length` bytes of memory from `address` on. It can come out shorter than asked. */
  range: (address: number, length: number) => [start: number, end: number] | null;
  /** The text at `address`, up to its first zero byte. */
  text: (address: number, max: number) => string;
}

const MACHINES = tables.machine as Record<string, number>, SUBSYSTEMS = tables.subsystem as Record<string, number>;
const FILE_FLAGS = tables.coff as [string, number][], DLL_FLAGS = tables.dll as [string, number][], SECTION_FLAGS = tables.scn as [string, number][];

function parse(b: Uint8Array): Program | null {
  const n = b.length, view = new DataView(b.buffer, b.byteOffset, n);
  // Past the end of the file everything reads as zero.
  const u8 = (at: number) => at < n ? b[at]! : 0;
  const u16 = (at: number) => at + 2 <= n ? view.getUint16(at, true) : u8(at) | u8(at + 1) << 8;
  const u32 = (at: number) => at + 4 <= n ? view.getUint32(at, true) : (u8(at) | u8(at + 1) << 8 | u8(at + 2) << 16 | u8(at + 3) << 24) >>> 0;
  const u64 = (at: number) => u32(at) + u32(at + 4) * 4294967296;

  if (n < 64 || u16(0) !== 0x5a4d) return null;
  const pe = u32(60);
  if (pe > n || pe + 24 > n || u32(pe) !== 0x4550) return null;
  const file = pe + 4, optional = file + 20, wide = u16(optional) === 0x20b;
  if (Math.min(0x200, n - optional) < (wide ? 73 : 69)) return null;

  const word = wide ? u64 : u32, step = wide ? 8 : 4;
  const sectionAlignment = u32(optional + 32), fileAlignment = u32(optional + 36), entry = u32(optional + 16), imageSize = u32(optional + 56);
  const directoryCount = optional + 76 + 4 * step;
  const header = [
    u32(file + 4), u16(file + 2), u32(file + 12), u16(file + 16), u32(file + 8), MACHINES[u16(file)] ?? 0, SUBSYSTEMS[u16(optional + 68)] ?? 0,
    u16(optional + 44), u16(optional + 46), u8(optional + 2), u8(optional + 3), u16(optional + 40), u16(optional + 42), u16(optional + 48), u16(optional + 50),
    u32(optional + 4), u32(optional + 60), imageSize, u32(optional + 8), u32(optional + 12),
    word(optional + 72), word(optional + 72 + step), word(optional + 72 + 2 * step), word(optional + 72 + 3 * step),
    entry, u32(optional + 20), wide ? u64(optional + 24) : u32(optional + 28), sectionAlignment, u32(optional + 64), u32(directoryCount),
    ...FILE_FLAGS.map(([, f]) => u16(file + 18) & f ? 1 : 0), ...DLL_FLAGS.map(([, f]) => u16(optional + 70) & f ? 1 : 0),
    ...[0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 36, 38].map(u16), pe,
  ];

  const directories: Program["directories"] = [];
  for (let i = 0, at = directoryCount + 4; i < (u32(directoryCount) & 0x7fffffff) && i < 16 && at < n; i++, at += 8) directories.push({ address: u32(at), size: u32(at + 4) });

  // Sections, with pefile's rules for rounding and for giving up on broken ones.
  const roundFile = (x: number) => x - x % 512;
  const unit = sectionAlignment < 0x1000 ? fileAlignment : sectionAlignment, roundMemory = (x: number) => unit ? x - x % unit : x;
  const table = optional + u16(file + 16), listed = u16(file + 2);
  const sections: Section[] = [];
  for (let i = 0; i < listed && i < 0x800; i++) {
    const at = table + 40 * i;
    if (at >= n) break;
    if (at + 40 > n) return null;
    if (b.subarray(at, at + 40).every((x) => !x)) break;
    const virtualSize = u32(at + 8), virtualAddress = u32(at + 12), rawSize = u32(at + 16), rawAddress = u32(at + 20);
    const oddities = [rawSize + rawAddress > n, roundFile(rawAddress) > n, virtualSize > 0x10000000, roundMemory(virtualAddress) > 0x10000000, fileAlignment !== 0 && rawAddress % fileAlignment !== 0];
    if (oddities.filter(Boolean).length >= 3) break;
    let s = at, e = at + 8;
    while (s < e && !b[s]) s++;
    while (e > s && !b[e - 1]) e--;
    const name = utf8Name.decode(b.subarray(s, e)).replaceAll("\uFFFD", "").toLowerCase();
    sections.push({ name, flags: u32(at + 36), virtualSize, virtualAddress, rawSize, rawAddress, fileStart: 0, start: 0, end: 0 });
  }
  sections.sort((x, y) => x.virtualAddress - y.virtualAddress);
  sections.forEach((s, i) => {
    s.fileStart = sectionAlignment < 0x1000 && s.rawAddress === s.virtualAddress ? s.virtualAddress : roundFile(s.rawAddress);
    s.start = roundMemory(s.virtualAddress);
    const following = sections[i + 1]?.virtualAddress;
    let size = n - s.fileStart < s.rawSize ? s.virtualSize : Math.max(s.rawSize, s.virtualSize);
    if (following !== undefined && following > s.virtualAddress && s.start + size > following) size = following - s.start;
    s.end = s.start + size;
  });
  const starts = sections.filter((s) => s.rawAddress > 0).map((s) => roundFile(s.rawAddress)), first = starts.length ? Math.min(...starts) : 0;
  const tableEnd = listed > 0 && sections.length ? table + 40 * listed : table, headerEnd = Math.min(n, !first || first < tableEnd ? tableEnd : first);

  // pefile looks first at the section it found last. That matters when broken sections overlap.
  let last: Section | undefined;
  const sectionAt = (address: number) => {
    const holds = (s: Section) => s.start <= address && address < s.end;
    if (last && holds(last)) return last;
    const s = sections.find(holds);
    if (s) last = s;
    return s;
  };
  const offset = (address: number) => {
    const s = sectionAt(address);
    return s ? address - s.start + s.fileStart : address < n ? address : -1;
  };
  const range: Program["range"] = (address, length) => {
    const s = sectionAt(address);
    if (!s) return address < headerEnd ? [address, Math.min(address + length, headerEnd)] : address < n ? [address, Math.min(address + length, n)] : null;
    const at = address - s.start + s.fileStart;
    return [at, Math.max(at, Math.min(at + length, s.rawAddress + s.rawSize, n))];
  };
  const text: Program["text"] = (address, max) => {
    const [at, end] = sectionAt(address) ? range(address, max)! : [address, Math.min(address + max, n)];
    let e = at;
    while (e < end && b[e]) e++;
    return at < end ? latin1.decode(b.subarray(at, e)) : "";
  };

  let top = table <= n ? table : 0;
  const cover = (end: number) => { if (end > top && end <= n) top = end; };
  for (const s of sections) cover(s.rawAddress + s.rawSize);
  directories.forEach((d, i) => { // number 4, the signature, is where an overlay usually lies
    const at = i === 4 ? -1 : offset(d.address);
    if (at >= 0) cover(at + d.size);
  });
  return { b, wide, header, entry, imageSize, directories, sections, overlay: top < n ? top : -1, u32, offset, range, text };
}

// ---- What the program asks Windows for ----

const LIBRARY_NAME = /^[A-Za-z0-9!#$%&'()\-@^_`{}~+,.;=\[\]:\\\/]*$/, FUNCTION_NAME = /^[A-Za-z0-9._?@$()<>]*$/;
const ORDINALS = tables.ord as Record<string, Record<string, string>>;
type Thunk = { ordinal: number } | { address: number };

/** Library name -> function names. The limits against endless and circular tables are pefile's. */
function imports(p: Program): Map<string, string[]> {
  const out = new Map<string, string[]>(), size = p.wide ? 8 : 4;
  let address = p.directories[1]?.address ?? 0, total = 0, failures = 0;
  if (!address) return out;

  const readTable = (start: number, max: number): Thunk[] | null => {
    const thunks: Thunk[] = [], seen = new Set<number>(), low = [Infinity, -Infinity] as [number, number], high = [Infinity, -Infinity] as [number, number];
    let repeats = 0;
    for (let at = start; at; at += size) {
      if (at >= start + max || total > 0x2000) break;
      total++;
      if (repeats >= 15 || low[1] - low[0] > 0x8000000 || high[1] - high[0] > 0x8000000) return [];
      const r = p.range(at, size);
      if (!r || r[1] - r[0] !== size) return null;
      const lo = p.u32(r[0]), hi = p.wide ? p.u32(r[0] + 4) : 0, value = hi * 4294967296 + lo;
      if (value >= start && value <= at) break;
      if ((p.wide ? hi : lo) >= 0x80000000) {
        if ((lo & 0x7fffffff) > 0xffff) return [];
        thunks.push({ ordinal: lo & 0xffff });
        continue;
      }
      if (!value) break;
      const spread = value >= 4294967296 ? high : low;
      if (seen.has(value)) repeats++;
      seen.add(value);
      spread[0] = Math.min(spread[0], value); spread[1] = Math.max(spread[1], value);
      thunks.push({ address: value });
    }
    return thunks;
  };

  for (;;) {
    const r = p.range(address, 20);
    if (!r || r[1] - r[0] !== 20) break;
    const [lookup, stamp, chain, name, thunk] = [0, 4, 8, 12, 16].map((i) => p.u32(r[0] + i)) as [number, number, number, number, number];
    if (!(lookup || stamp || chain || name || thunk)) break;
    let max = p.b.length - p.offset(address);
    address += 20;
    if (address > lookup || address > thunk) max = Math.max(address - lookup, address - thunk);

    const fromLookup = readTable(lookup, max), fromThunk = readTable(thunk, max);
    const thunks = fromLookup?.length ? fromLookup : fromThunk ?? [];
    let functions: (string | number)[] = [], bad = 0;
    for (const [i, t] of thunks.entries()) {
      if ("ordinal" in t) { if (t.ordinal) functions.push(t.ordinal); continue; }
      if (!p.range(t.address, 2)) { functions = []; break; }
      const text = p.text(t.address + 2, 0x200);
      if (FUNCTION_NAME.test(text)) { if (text) functions.push(text); continue; }
      if (bad > 1000 && bad === i) { functions = []; break; }
      bad++;
    }
    if (failures > 5) break;
    if (!functions.length) { failures++; continue; }
    let library = p.text(name, 0x200);
    if (!LIBRARY_NAME.test(library)) library = "*invalid*";
    if (!library) continue;
    const known = ORDINALS[library.toLowerCase()];
    out.set(library, functions.map((f) => typeof f === "string" ? f : known?.[f] ?? `${library}:ordinal${f}`));
  }
  return out;
}

function hasRelocations(p: Program): boolean {
  const d = p.directories[5];
  if (!d?.address || !d.size) return false;
  const r = p.range(d.address, 8);
  if (!r || r[1] - r[0] !== 8) return false;
  const page = p.u32(r[0]), size = p.u32(r[0] + 4);
  return (page > 0 || size > 0) && page <= p.imageSize && size <= p.imageSize;
}

// ---- All together ----

const READ = 0x40000000, WRITE = 0x80000000, EXECUTE = 0x20000000;

/** Returns null when the bytes are not a Windows program, or one too broken for Windows to start. */
export function features(b: Uint8Array): Float32Array | null {
  const p = parse(b);
  // Thousands of sections that all name the same bytes would take minutes. No ordinary program comes near this.
  if (!p || p.sections.reduce((sum, s) => sum + Math.min(s.rawSize, b.length), 0) > 16 * b.length) return null;
  const v = new Float64Array(VECTOR_LENGTH), n = b.length, { sections } = p;
  v[AT.size] = n;
  v[AT.entropy] = byteEntropy(b, 0, n);
  strings(b, v);
  v.set(p.header, AT.header);

  const at = AT.sections, entropies = sections.map((s) => byteEntropy(b, s.fileStart, Math.min(s.fileStart + s.rawSize, s.rawAddress + s.rawSize)));
  const overlay = p.overlay < 0 ? 0 : n - p.overlay, overlayEntropy = overlay ? byteEntropy(b, p.overlay, n) : 0;
  const allEntropies = [...entropies, overlayEntropy, 0], shares = [...sections.map((s) => s.rawSize / n), overlay / n, 0], growth = [...sections.map((s) => s.rawSize / Math.max(s.virtualSize, 1)), 0];
  const count = (f: (s: Section) => unknown) => sections.filter(f).length, max = (x: number[]) => x.reduce((a, c) => c > a ? c : a), min = (x: number[]) => x.reduce((a, c) => c < a ? c : a);
  v.set([
    sections.length, count((s) => !s.rawSize), count((s) => !s.name), count((s) => s.flags & READ && s.flags & EXECUTE), count((s) => s.flags & WRITE),
    max(allEntropies), min(allEntropies), max(shares), min(shares), max(growth), min(growth),
  ], at);
  sections.forEach((s, i) => {
    addHashed(v, at + 11, 50, s.name, s.rawSize, true);
    addHashed(v, at + 61, 50, s.name, s.virtualSize, true);
    addHashed(v, at + 111, 50, s.name, entropies[i]!, true);
    for (const [flag, bit] of SECTION_FLAGS) if (s.flags & bit) addHashed(v, at + 161, 50, `${s.name}:${flag}`, 1, true);
  });
  const entrySection = sections.findLast((s) => s.start <= p.entry && p.entry < s.end)?.name || sections.find((s) => s.name && s.flags & EXECUTE)?.name || "";
  addHashed(v, at + 211, 10, entrySection, 1, true);
  v[at + 221] = overlay; v[at + 222] = overlay / n; v[at + 223] = overlayEntropy;

  const libraries = new Set<string>();
  let functions = 0;
  for (const [library, names] of imports(p)) {
    const name = library.toLowerCase();
    libraries.add(name);
    functions += names.length;
    for (const f of names) addHashed(v, AT.imports + 258, 1024, `${name}:${f}`, 1, false);
  }
  for (const name of libraries) addHashed(v, AT.imports + 2, 256, name, 1, false);
  v[AT.imports] = functions; v[AT.imports + 1] = libraries.size;

  // The reference leaves out the last directory, whichever that is.
  p.directories.slice(0, -1).forEach((d, i) => { v[AT.directories + 2 * i] = d.size; v[AT.directories + 2 * i + 1] = d.address; });
  v[AT.directories + 32] = hasRelocations(p) ? 1 : 0;
  return Float32Array.from(v);
}
