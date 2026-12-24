/**
 * Reads ZIP archives. Tools disagree on what a contradictory archive holds, and that is how files are hidden from scanners.
 * So this reads whatever one of the tools might see, and marks as broken what contradicts itself.
 */
import { extension } from "./kind.ts";

export interface Entry {
  /** Normally one. An archive can give several, and each tool shows another. */
  names: string[];
  /** As stated, which can be a lie. */
  size: number;
  /** Contradicts itself, or is damaged. read() finds out. */
  broken: boolean;
  /** Unpacks the first `max` bytes, however much the archive claims or hides. */
  read: (max: number) => Promise<Uint8Array>;
}

export interface Archive {
  entries: Entry[];
  /** Contradicts itself, or is damaged. Reading the entries finds out more. */
  broken: boolean;
  /** Not everything is listed. */
  more: boolean;
}

/** What a scan may still list and unpack. All archives in it share one budget. */
export interface Budget { entries: number; bytes: number }

export class Unreadable extends Error {
  constructor(readonly reason: "encrypted" | "unsupported" | "broken" | "too-large") { super(reason); }
}

const END = 0x06054b50, END_64 = 0x06064b50, LOCATOR_64 = 0x07064b50, CENTRAL = 0x02014b50, LOCAL = 0x04034b50;
const MAX_16 = 0xffff, MAX_32 = 0xffffffff, MAX_DIRECTORY = 8 << 20;
const WINDOW = 256 << 10, PIECE = 64 << 10;
const STORED = 0, DEFLATED = 8, AES = 99;
const ENCRYPTED = 1 << 0 | 1 << 6 | 1 << 13, SIZES_LATER = 1 << 3;
const SIZES_64 = 0x0001, OTHER_NAME = 0x7075;

class Bytes {
  private readonly view: DataView;
  constructor(readonly b: Uint8Array) { this.view = new DataView(b.buffer, b.byteOffset, b.length); }
  u16(at: number) { return this.view.getUint16(at, true); }
  u32(at: number) { return this.view.getUint32(at, true); }
  u64(at: number) { return Number(this.view.getBigUint64(at, true)); }
}

/** Reads ahead, because each read of a Blob takes a browser about a millisecond, and an archive can hold thousands of small files. */
class Source {
  private from = 0;
  private window = new Uint8Array();
  constructor(private readonly blob: Blob) {}
  get size() { return this.blob.size; }
  async bytes(from: number, length: number): Promise<Uint8Array> {
    if (from < 0 || from + length > this.size) throw new Unreadable("broken");
    if (from < this.from || from + length > this.from + this.window.length) {
      this.window = new Uint8Array(await this.blob.slice(from, from + Math.max(length, WINDOW)).arrayBuffer());
      this.from = from;
    }
    return this.window.subarray(from - this.from, from - this.from + length);
  }
  async read(from: number, length: number): Promise<Bytes> { return new Bytes(await this.bytes(from, length)); }
  async starts(at: number, signature: number): Promise<boolean> { return at >= 0 && at + 4 <= this.size && (await this.read(at, 4)).u32(0) === signature; }
}

/** Old archives do not say how their names are written. Japanese Windows used Shift_JIS. A wrong guess still keeps the ending, which is what counts here. */
function decodeName(raw: Uint8Array): string {
  for (const encoding of ["utf-8", "shift_jis"]) try { return new TextDecoder(encoding, { fatal: true }).decode(raw); } catch { /* try the next one */ }
  return new TextDecoder("latin1").decode(raw).replaceAll("\xff", "\xa0"); // the blank of DOS
}

/** The additional fields of an entry: those of its `numbers` that need 64 bits, and other names. */
function additional<T extends number[]>(d: Bytes, from: number, end: number, numbers: T): { numbers: T; others: string[] } {
  const others: string[] = [];
  for (let x = from; x + 4 <= end; ) {
    const id = d.u16(x), start = x + 4, to = start + d.u16(x + 2);
    if (to > end) break;
    if (id === SIZES_64) {
      let p = start;
      numbers.forEach((n, i) => { if (n === MAX_32 && p + 8 <= to) { numbers[i] = d.u64(p); p += 8; } });
    } else if (id === OTHER_NAME && to > start + 5) others.push(decodeName(d.b.subarray(start + 5, to)));
    x = to;
  }
  return { numbers, others };
}

interface Ending {
  /** Where the directory may start: right before the end, where some tools look, or at the stated place. Normally these are the same. */
  starts: number[];
  end: number; size: number; count: number; stated: number;
  broken: boolean;
}

async function findEnding(file: Source): Promise<Ending> {
  const from = Math.max(0, file.size - 22 - MAX_16), tail = await file.read(from, file.size - from);
  let at = tail.b.length - 22;
  while (at >= 0 && tail.u32(at) !== END) at--;
  if (at < 0) throw new Unreadable("broken");
  let broken = at + 22 + tail.u16(at + 20) > tail.b.length, end = from + at, [count, size, stated] = [tail.u16(at + 10), tail.u32(at + 12), tail.u32(at + 16)];
  if (at >= 20 && tail.u32(at - 20) === LOCATOR_64) {
    const near = end - 20 - 56, large = await file.starts(near, END_64) ? near : tail.u64(at - 12);
    if (await file.starts(large, END_64)) {
      const d = await file.read(large, 56), numbers = [d.u64(32), d.u64(40), d.u64(48)] as const;
      broken ||= count !== MAX_16 && count !== numbers[0] || size !== MAX_32 && size !== numbers[1] || stated !== MAX_32 && stated !== numbers[2];
      [count, size, stated] = numbers;
      end = large;
    } else broken = true;
  }
  const starts: number[] = [];
  for (const start of new Set([end - size, stated])) if (start < end && await file.starts(start, CENTRAL)) starts.push(start);
  if (!starts.length && (size || count)) throw new Unreadable("broken");
  return { starts, end, size, count, stated, broken: broken || starts.length > 1 };
}

/** Lists what the archive holds, and what an archive in front of it holds. */
export async function openZip(blob: Blob, budget: Budget, fronts = 3): Promise<Archive> {
  const file = new Source(blob), { starts, end, size, count, stated, broken } = await findEnding(file);
  const out: Archive = { entries: [], broken, more: false }, places = new Set<number>();
  for (const start of starts) {
    const d = await file.read(start, Math.min(end - start, MAX_DIRECTORY)), moved = start === end - size ? start - stated : 0; // everything lies behind its stated place if something was put in front
    let at = 0, seen = 0;
    while (at + 46 <= d.b.length && d.u32(at) === CENTRAL && budget.entries) {
      const nameEnd = at + 46 + d.u16(at + 28), extraEnd = nameEnd + d.u16(at + 30), next = extraEnd + d.u16(at + 32);
      if (next > d.b.length) break;
      budget.entries--; seen++;
      const name = decodeName(d.b.subarray(at + 46, nameEnd)), method = d.u16(at + 10);
      const { numbers: [entrySize, packedSize, place], others } = additional(d, nameEnd, extraEnd, [d.u32(at + 24), d.u32(at + 20), d.u32(at + 42)] as [number, number, number]);
      const entry: Packed = {
        names: [], broken: false, size: entrySize, packedSize, method, encrypted: (d.u16(at + 8) & ENCRYPTED) !== 0 || method === AES, at: place + moved,
        read: (max) => unpack(file, entry, max, budget, out, places),
      };
      // Another name is there because the first could not be written well, so it is the better one to show. With another ending it is a trick.
      for (const n of [...others.filter((o) => extension(o) === extension(name)), name, ...others]) addName(entry, n);
      places.add(entry.at);
      if (!(/[/\\]\.?$/.test(name) && packedSize <= 2)) out.entries.push(entry); // the rest are folders
      at = next;
    }
    if (!budget.entries && at < size || end - start > MAX_DIRECTORY) out.more = true;
    else if (at !== size || seen % 65536 !== count % 65536) out.broken = true;
  }

  if (out.more) return out;

  // Something in front can be an archive of its own, which other tools open instead of this one, or an entry that the directory hides.
  const front = places.size ? [...places].reduce((a, b) => Math.min(a, b)) : end;
  if (front > 0) {
    const other = fronts ? await openZip(blob.slice(0, front), budget, fronts - 1).catch((e: unknown) => { if (e instanceof Unreadable) return null; throw e; }) : null;
    if (other) { out.entries.push(...other.entries); out.more = other.more; }
    if (other?.entries.length || await file.starts(0, LOCAL)) out.broken = true;
  }
  return out;
}

interface Packed extends Entry { packedSize: number; method: number; encrypted: boolean; at: number }

function addName(entry: Entry, name: string): void {
  if (entry.names.includes(name)) return;
  const zero = name.indexOf("\0"); // some tools stop reading a name here, others do not
  if (zero >= 0) entry.names.push(name.slice(0, zero));
  entry.names.push(name);
  if (extension(name) !== extension(entry.names[0]!)) entry.broken = true;
}

async function unpack(file: Source, entry: Packed, max: number, budget: Budget, archive: Archive, places: Set<number>): Promise<Uint8Array> {
  const local = await file.read(entry.at, 30);
  if (local.u32(0) !== LOCAL) throw new Unreadable("broken");
  const flags = local.u16(6), nameLength = local.u16(26), extraLength = local.u16(28), from = entry.at + 30 + nameLength + extraLength;
  const own = await file.read(entry.at + 30, nameLength + extraLength);

  // The entry repeats what the directory says, and tools differ in which of the two they believe.
  const { numbers: [size, packedSize], others } = additional(own, nameLength, own.b.length, [local.u32(22), local.u32(18)] as [number, number]);
  const agrees = (here: number, there: number) => here === there || !here && (flags & SIZES_LATER) !== 0;
  if (local.u16(8) !== entry.method || !agrees(size, entry.size) || !agrees(packedSize, entry.packedSize)) entry.broken = true;
  entry.packedSize = Math.max(entry.packedSize, packedSize);
  for (const n of [decodeName(own.b.subarray(0, nameLength)), ...others]) addName(entry, n);

  const to = from + entry.packedSize;
  try {
    if (entry.encrypted || flags & ENCRYPTED) throw new Unreadable("encrypted");
    if (entry.method !== STORED && entry.method !== DEFLATED) throw new Unreadable("unsupported");
    const end = Math.min(to, file.size), wanted = Math.min(max, budget.bytes);
    const b = entry.method === STORED || end === from ? await file.bytes(from, Math.min(end - from, wanted)) : await inflate(file, from, end, wanted, entry);
    if (b.length < wanted ? b.length !== entry.size : b.length > entry.size) entry.broken = true;
    budget.bytes -= b.length;
    if (!budget.bytes) throw new Unreadable("too-large");
    return b;
  } finally {
    // Tools that read from front to back see what follows an entry, listed or not.
    if (!archive.more) for (const gap of flags & SIZES_LATER ? [0, 12, 16, 20, 24] : [0]) if (!places.has(to + gap) && await file.starts(to + gap, LOCAL)) archive.broken = true;
  }
}

async function inflate(file: Source, from: number, end: number, max: number, entry: Entry): Promise<Uint8Array> {
  let at = from;
  const packed = new ReadableStream<BufferSource>({
    async pull(out) {
      const piece = await file.bytes(at, Math.min(PIECE, end - at));
      at += piece.length;
      if (piece.length) out.enqueue(piece as Uint8Array<ArrayBuffer>);
      if (at >= end) out.close();
    },
  });
  const reader = packed.pipeThrough(new DecompressionStream("deflate-raw")).getReader(), parts: Uint8Array[] = [];
  let length = 0;
  try {
    while (length < max) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      length += value.length;
    }
  } catch (e) {
    if (!(e instanceof TypeError || e instanceof Unreadable)) throw e;
    entry.broken = true; // what came before the damage still counts
  } finally { reader.cancel().catch(() => {}); }
  const out = new Uint8Array(Math.min(length, max));
  let filled = 0;
  for (const part of parts) { out.set(part.subarray(0, out.length - filled), filled); filled += part.length; }
  return out;
}
