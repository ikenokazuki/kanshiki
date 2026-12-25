/**
 * Reads ZIP archives. An archive describes each entry twice, in its directory and in front of the entry itself, and tools differ in what they believe
 * if the two do not agree. That is how files are hidden from scanners. So this reads every version, and marks as broken what contradicts itself.
 */
import { inflate } from "./inflate.ts";
import { extension } from "./kind.ts";

export interface Entry {
  /** Normally one. If there are several, each tool shows another. */
  names: string[];
  /** As stated, which can be a lie. */
  size: number;
  /** Contradicts itself, or is damaged. read() finds out. */
  broken: boolean;
  /** Unpacks the first `max` bytes, however much the archive claims or hides. */
  read: (max: number) => Promise<Uint8Array>;
}

export interface Archive {
  /** Reading one can add others: what the directory does not mention, or describes differently. */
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
const MAX_16 = 0xffff, MAX_32 = 0xffffffff, MAX_DIRECTORY = 8 << 20, MAX_FRONTS = 3, WINDOW = 256 << 10;
const STORED = 0, DEFLATED = 8, ENCRYPTED = 1, SIZES_LATER = 8;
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
    if (length > WINDOW) return new Uint8Array(await this.blob.slice(from, from + length).arrayBuffer());
    if (from < this.from || from + length > this.from + this.window.length) {
      this.window = new Uint8Array(await this.blob.slice(from, from + WINDOW).arrayBuffer());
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

interface Header {
  names: string[]; flags: number;
  /** The lower half of the number. Nothing uses the other half, and some tools ignore it. */
  method: number;
  size: number; packedSize: number; place: number; end: number;
}

/** Both kinds of headers have the same fields from the flags on, which are at `at`. The name and the additional fields come later. */
function parse(d: Bytes, at: number, nameAt: number, place: number): Header {
  const nameEnd = nameAt + d.u16(at + 20), end = nameEnd + d.u16(at + 22), name = decodeName(d.b.subarray(nameAt, nameEnd)), others: string[] = [];
  let size = d.u32(at + 16), packedSize = d.u32(at + 12);
  for (let x = nameEnd; x + 4 <= d.b.length && x < end; ) {
    const id = d.u16(x), to = x + 4 + d.u16(x + 2);
    if (to > Math.min(end, d.b.length)) break;
    x += 4;
    if (id === SIZES_64) {
      const larger = (n: number) => { if (n !== MAX_32 || x + 8 > to) return n; x += 8; return d.u64(x - 8); };
      size = larger(size); packedSize = larger(packedSize); place = larger(place);
    } else if (id === OTHER_NAME && to > x + 5) others.push(decodeName(d.b.subarray(x + 5, to)));
    x = to;
  }
  // Another name is there because the first could not be written well, so it is the better one to show. With another ending it is a trick.
  const names = [...others.filter((o) => extension(o) === extension(name)), name, ...others].flatMap((n) => n.includes("\0") ? [n.split("\0", 1)[0]!, n] : [n]); // some tools stop at a zero
  return { names: [...new Set(names)], flags: d.u16(at), method: d.b[at + 2]!, size, packedSize, place, end };
}

interface Ending {
  /** Where the directory may start: right before the end, where some tools look, or at the stated place. Normally these are the same. */
  starts: number[];
  end: number; size: number; count: number; stated: number;
  broken: boolean;
}

/** The last one that ends before `limit`. */
async function findEnding(file: Source, limit: number): Promise<Ending | null> {
  const from = Math.max(0, limit - 22 - MAX_16), tail = await file.read(from, limit - from);
  let at = tail.b.length - 22;
  while (at >= 0 && tail.u32(at) !== END) at--;
  if (at < 0) return null;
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
  return { starts, end, size, count, stated, broken: broken || starts.length !== (size || count ? 1 : 0) };
}

/** Lists what the archive holds, and what archives in front of it hold. */
export async function openZip(blob: Blob, budget: Budget): Promise<Archive> {
  /** Where the directories and what they mention start. */
  const places = new Set<number>();
  const file = new Source(blob), out: Archive = { entries: [], broken: false, more: false };

  /** Adds the entry at `at` as `header` describes it, which is its own header or, if `listed`, the one in the directory. */
  function add(header: Header, at: number, listed: boolean): void {
    if (!budget.entries) { out.more = true; return; }
    budget.entries--;
    const entry: Entry = { names: [], size: header.size, broken: false, read }, { flags, method, packedSize } = header;
    const addNames = (names: string[]) => { for (const n of names) if (!entry.names.includes(n)) { entry.names.push(n); if (extension(n) !== extension(entry.names[0]!)) entry.broken = true; } };
    addNames(header.names);
    out.entries.push(entry);

    async function read(max: number): Promise<Uint8Array> {
      const own = await ownHeader(at);
      if (!own) throw new Unreadable("broken");
      const from = at + own.end;
      if (listed) {
        listed = false; // once is enough
        if (own.flags & SIZES_LATER) { own.size ||= header.size; own.packedSize ||= packedSize; }
        addNames(own.names);
        const other = own.method !== method || ((own.flags ^ flags) & ENCRYPTED) !== 0 || own.packedSize !== packedSize;
        if (other || own.size !== header.size) entry.broken = true;
        if (other) add(own, at, false);
      }
      let to = from + packedSize;
      try {
        if (flags & ENCRYPTED) throw new Unreadable("encrypted");
        if (method !== STORED && method !== DEFLATED) throw new Unreadable("unsupported");
        const wanted = Math.min(max, budget.bytes), rest = file.size - from;
        let data: Uint8Array;
        if (method === STORED) data = await file.bytes(from, Math.min(packedSize, rest, wanted));
        else {
          // The packed data tell where they end, whatever size is stated. For the wanted bytes, no ordinary tool writes more than this.
          const enough = Math.min(rest, Math.ceil(wanted * 1.25) + 4096);
          let result = inflate(await file.bytes(from, Math.min(packedSize, enough)), wanted);
          if (result.end === "cut" && packedSize < enough) result = inflate(await file.bytes(from, enough), wanted);
          data = result.data;
          if (result.end === "end" && result.used !== packedSize) { to = from + result.used; entry.broken = true; }
        }
        if (data.length < wanted ? data.length !== header.size : data.length > header.size) entry.broken = true;
        budget.bytes -= data.length;
        if (!budget.bytes) throw new Unreadable("too-large");
        return data;
      } finally {
        await addUnlisted(to);
      }
    }
  }
  async function ownHeader(at: number): Promise<Header | null> {
    if (at + 30 > file.size || !await file.starts(at, LOCAL)) return null;
    const d = await file.read(at, 30), length = 30 + d.u16(26) + d.u16(28);
    return at + length > file.size ? null : parse(await file.read(at, length), 6, 30, at);
  }
  /** Adds the next entry if the directory does not mention it. Tools that read from front to back find it, whatever stands in between. */
  async function addUnlisted(from: number): Promise<void> {
    while (from + 4 <= file.size && !out.more) {
      const d = await file.read(from, Math.min(4096, file.size - from));
      for (let i = d.b.indexOf(0x50); i >= 0 && i + 4 <= d.b.length; i = d.b.indexOf(0x50, i + 1)) {
        const at = from + i;
        if (places.has(at)) return;
        const header = d.u32(i) === LOCAL ? await ownHeader(at) : null;
        if (!header) continue;
        out.broken = true;
        places.add(at);
        return add(header, at, false);
      }
      from += d.b.length - 3;
    }
  }

  // What stands in front can be an archive of its own, which other tools open instead of this one.
  for (let limit = file.size, n = 0; !out.more; n++) {
    const ending = await findEnding(file, limit), known = out.entries.length;
    if (!ending) { if (!n) out.broken = true; break; }
    if (n > MAX_FRONTS) { out.more = true; break; }
    const { starts, end, size, count, stated } = ending;
    let { broken } = ending;
    limit = end;
    for (const start of starts) {
      const d = await file.read(start, Math.min(end - start, MAX_DIRECTORY));
      let at = 0, seen = 0, moved = start === end - size ? start - stated : 0; // everything lies behind its stated place if something was put in front
      if (moved && d.b.length >= 46 && !await file.starts(d.u32(42) + moved, LOCAL) && await file.starts(d.u32(42), LOCAL)) { moved = 0; broken = true; }
      places.add(start);
      for (; at + 46 <= d.b.length && d.u32(at) === CENTRAL && !out.more; seen++) {
        const header = parse(d, at + 8, at + 46, d.u32(at + 42)), place = header.place + moved;
        places.add(place);
        limit = Math.min(limit, place);
        add(header, place, true);
        at = header.end + d.u16(at + 32);
      }
      if (end - start > MAX_DIRECTORY) out.more = true;
      if (!out.more && (at !== size || seen !== count)) broken = true;
    }
    if (n) await addUnlisted(end); // what stands between two archives
    if (n ? out.entries.length > known : broken) out.broken = true; // an empty one in front hides nothing
  }
  await addUnlisted(0);
  return out;
}
