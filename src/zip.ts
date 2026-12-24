/**
 * Reads ZIP archives, trusting nothing they say about themselves. Tools disagree on what a contradictory archive holds,
 * so contradictions are reported as "broken" instead of picking a side.
 */
import { extension } from "./kind.ts";

export interface Entry {
  name: string;
  rawName: Uint8Array;
  /** As the directory states them. */
  size: number; packedSize: number;
  method: number;
  encrypted: boolean;
  /** Where it starts in the file. */
  at: number;
}

export interface Archive {
  entries: Entry[];
  /** Part of the directory could not be read, or it contradicts itself. */
  broken: boolean;
  /** There are more entries than asked for. */
  more: boolean;
  /** Unpacks an entry, stopping after `max` bytes, however much the archive claims or hides. */
  read: (entry: Entry, max: number) => Promise<Uint8Array>;
}

export class Unreadable extends Error {
  constructor(readonly reason: "encrypted" | "unsupported" | "broken") { super(reason); }
}

const END = 0x06054b50, END_64 = 0x06064b50, LOCATOR_64 = 0x07064b50, CENTRAL = 0x02014b50, LOCAL = 0x04034b50;
const MAX_16 = 0xffff, MAX_32 = 0xffffffff, MAX_DIRECTORY = 64 << 20;
const WINDOW = 256 << 10, PIECE = 64 << 10;
const STORED = 0, DEFLATED = 8, AES = 99;
const ENCRYPTED = 1 << 0 | 1 << 6 | 1 << 13;
const SIZES_64 = 0x0001, UNICODE_NAME = 0x7075;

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
}

/** Old archives do not say how their names are written. Japanese Windows used Shift_JIS. A wrong guess still keeps the ending, which is what counts here. */
function decodeName(raw: Uint8Array): string {
  for (const encoding of ["utf-8", "shift_jis"]) try { return new TextDecoder(encoding, { fatal: true }).decode(raw); } catch { /* try the next one */ }
  return new TextDecoder("latin1").decode(raw);
}

/** Finds the directory. `moved` is how far the archive lies behind the places it states, because something was put in front of it. */
async function locate(file: Source): Promise<{ start: number; size: number; count: number; moved: number; ambiguous: boolean }> {
  const from = Math.max(0, file.size - 22 - MAX_16), tail = await file.read(from, file.size - from);
  let end = tail.b.length - 22;
  while (end >= 0 && !(tail.u32(end) === END && end + 22 + tail.u16(end + 20) <= tail.b.length)) end--;
  if (end < 0) throw new Unreadable("broken");
  let count = tail.u16(end + 10), size = tail.u32(end + 12), stated = tail.u32(end + 16), endsAt = from + end;
  if ((count === MAX_16 || size === MAX_32 || stated === MAX_32) && end >= 20 && tail.u32(end - 20) === LOCATOR_64) {
    for (const at of [endsAt - 20 - 56, tail.u64(end - 12)]) {
      const large = await file.read(at, 56);
      if (large.u32(0) !== END_64) continue;
      count = large.u64(32); size = large.u64(40); stated = large.u64(48); endsAt = at;
      break;
    }
  }
  const start = endsAt - size;
  if (!size && !count) return { start, size, count, moved: 0, ambiguous: false };
  // Some tools look right before the end, others at the stated place.
  const isThere = async (at: number) => at >= 0 && at + 46 <= file.size && (await file.read(at, 4)).u32(0) === CENTRAL;
  const beforeEnd = await isThere(start), asStated = stated !== start && await isThere(stated);
  if (!beforeEnd && !asStated) throw new Unreadable("broken");
  return { start: beforeEnd ? start : stated, size, count, moved: beforeEnd ? start - stated : 0, ambiguous: beforeEnd && asStated };
}

/** Lists what the archive holds, up to `max` entries. */
export async function openZip(blob: Blob, max: number): Promise<Archive> {
  const file = new Source(blob), found = await locate(file), d = await file.read(found.start, Math.min(found.size, MAX_DIRECTORY)), entries: Entry[] = [];
  const read: Archive["read"] = (entry, length) => unpack(file, entry, length);
  let broken = found.ambiguous, at = 0;
  while (at + 46 <= d.b.length && d.u32(at) === CENTRAL) {
    if (entries.length === max) return { entries, broken, more: true, read };
    const nameEnd = at + 46 + d.u16(at + 28), extraEnd = nameEnd + d.u16(at + 30), next = extraEnd + d.u16(at + 32);
    if (next > d.b.length) break;
    const rawName = d.b.subarray(at + 46, nameEnd), method = d.u16(at + 10);
    let name = decodeName(rawName), size = d.u32(at + 24), packedSize = d.u32(at + 20), place = d.u32(at + 42);
    for (let x = nameEnd; x + 4 <= extraEnd; ) {
      const id = d.u16(x), from = x + 4, to = from + d.u16(x + 2);
      if (to > extraEnd) break;
      if (id === SIZES_64) {
        let p = from;
        const large = (value: number) => { if (value !== MAX_32 || p + 8 > to) return value; p += 8; return d.u64(p - 8); };
        size = large(size); packedSize = large(packedSize); place = large(place);
      } else if (id === UNICODE_NAME && to > from + 5) {
        const better = decodeName(d.b.subarray(from + 5, to));
        if (extension(better) !== extension(name)) broken = true;
        name = better;
      }
      x = to;
    }
    const zero = name.indexOf("\0"); // some tools stop reading a name here, others do not
    if (zero >= 0) { broken = true; name = name.slice(0, zero); }
    entries.push({ name, rawName, size, packedSize, method, encrypted: (d.u16(at + 8) & ENCRYPTED) !== 0 || method === AES, at: place + found.moved });
    at = next;
  }
  const more = found.size > MAX_DIRECTORY;
  return { entries, broken: broken || !more && (at !== found.size || entries.length % 65536 !== found.count % 65536), more, read };
}

async function unpack(file: Source, entry: Entry, max: number): Promise<Uint8Array> {
  if (entry.encrypted) throw new Unreadable("encrypted");
  if (entry.method !== STORED && entry.method !== DEFLATED) throw new Unreadable("unsupported");
  const local = await file.read(entry.at, 30 + entry.rawName.length);
  if (local.u32(0) !== LOCAL || local.u16(8) !== entry.method || local.u16(26) !== entry.rawName.length || !entry.rawName.every((x, i) => x === local.b[30 + i])) throw new Unreadable("broken");
  if (local.u16(6) & ENCRYPTED) throw new Unreadable("encrypted");
  const from = entry.at + 30 + local.u16(26) + local.u16(28), to = from + entry.packedSize;
  if (to > file.size) throw new Unreadable("broken");
  if (entry.method === STORED) return file.bytes(from, Math.min(entry.packedSize, max));

  let at = from;
  const packed = new ReadableStream<BufferSource>({
    async pull(out) {
      const piece = await file.bytes(at, Math.min(PIECE, to - at));
      at += piece.length;
      if (piece.length) out.enqueue(piece as Uint8Array<ArrayBuffer>);
      if (at === to) out.close();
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
  } catch (e) { throw e instanceof TypeError ? new Unreadable("broken") : e; } finally { reader.cancel().catch(() => {}); }
  const out = new Uint8Array(Math.min(length, max));
  let end = 0;
  for (const part of parts) { out.set(part.subarray(0, out.length - end), end); end += part.length; }
  return out;
}
