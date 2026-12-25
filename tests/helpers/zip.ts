/** Builds ZIP archives, correct ones and ones that lie. */
import { deflateRawSync } from "node:zlib";
import { concat } from "./pe.ts";

export interface File {
  name: string | Uint8Array;
  data?: Uint8Array;
  /** What stands in the archive for the data, if it is not simply the data, packed. */
  packed?: Uint8Array;
  /** 0 stores, 8 packs. Any other number is only claimed. */
  method?: number;
  flags?: number;
  /** What the archive claims, where it differs from the truth: everywhere, in the entry's own header, or in the directory. */
  claims?: { size?: number; localName?: string; localFlags?: number; localMethod?: number; localSize?: number; listedSize?: number; listedPacked?: number | undefined };
  /** Writes the sizes not in front of the data but behind it, in a record of this length: 12, 16, 20 or 24. */
  sizesLater?: number;
  /** Stands in the archive, but not in its directory. */
  unlisted?: boolean;
  /** Additional fields in the directory, and in the entry's own header. */
  extra?: Uint8Array; localExtra?: Uint8Array;
}

export const utf8 = (s: string) => new TextEncoder().encode(s);

export function record(...fields: [size: 1 | 2 | 4 | 8, value: number][]): Uint8Array {
  const out = new Uint8Array(fields.reduce((n, [size]) => n + size, 0)), view = new DataView(out.buffer);
  let at = 0;
  for (const [size, value] of fields) {
    if (size === 8) view.setBigUint64(at, BigInt(value), true); else if (size === 4) view.setUint32(at, value, true); else if (size === 2) view.setUint16(at, value, true); else out[at] = value;
    at += size;
  }
  return out;
}

/** Packs numbers without regard to bytes, the lowest bit first, as deflate data are written. */
export function bits(...fields: [value: number, count: number][]): Uint8Array {
  const all = fields.flatMap(([value, count]) => Array.from({ length: count }, (_, i) => value >> i & 1)), out = new Uint8Array(Math.ceil(all.length / 8));
  all.forEach((bit, i) => { out[i >> 3]! |= bit << (i & 7); });
  return out;
}

interface Shape {
  /** For archives whose places count the data in front of them. */
  before?: number;
  /** The 64-bit format. */
  large?: boolean;
  comment?: Uint8Array;
  /** What the end record claims, where it differs from the truth. */
  count?: number; commentLength?: number; directorySize?: number; directoryAt?: number;
}

export function buildZip(files: File[], { before = 0, large = false, comment = new Uint8Array(), count = files.filter((f) => !f.unlisted).length, commentLength = comment.length, directorySize, directoryAt }: Shape = {}): Uint8Array<ArrayBuffer> {
  const locals: Uint8Array[] = [], central: Uint8Array[] = [];
  let at = before;
  for (const { name, data = new Uint8Array(), method = 8, sizesLater = 0, flags = sizesLater ? 8 : 0, claims = {}, extra = new Uint8Array(), localExtra = new Uint8Array(), unlisted = false, ...file } of files) {
    const raw = typeof name === "string" ? utf8(name) : name, localName = claims.localName === undefined ? raw : utf8(claims.localName);
    const packed = file.packed ?? (method === 8 ? new Uint8Array(deflateRawSync(data)) : data), size = claims.size ?? data.length;
    const local = concat(
      record([4, 0x04034b50], [2, 20], [2, claims.localFlags ?? flags], [2, claims.localMethod ?? method], [4, 0], [4, 0], [4, sizesLater ? 0 : packed.length], [4, sizesLater ? 0 : claims.localSize ?? size], [2, localName.length], [2, localExtra.length]), localName, localExtra,
      packed, sizesLater % 8 ? record([4, 0]) : record(...(sizesLater ? [[4, 0x08074b50], [4, 0]] as [4, number][] : [])), sizesLater ? record([sizesLater > 16 ? 8 : 4, packed.length], [sizesLater > 16 ? 8 : 4, size]) : record(),
    );
    const listed = claims.listedSize ?? size, listedPacked = claims.listedPacked ?? (claims.listedSize !== undefined && method === 0 ? listed : packed.length);
    const all = large ? concat(record([2, 1], [2, 24], [8, listed], [8, listedPacked], [8, at]), extra) : extra, max = 0xffffffff;
    if (!unlisted) central.push(concat(
      record([4, 0x02014b50], [2, 20], [2, 20], [2, flags], [2, method], [4, 0], [4, 0], [4, large ? max : listedPacked], [4, large ? max : listed]),
      record([2, raw.length], [2, all.length], [2, 0], [2, 0], [2, 0], [4, 0], [4, large ? max : at]), raw, all,
    ));
    locals.push(local);
    at += local.length;
  }
  const directory = concat(...central), end64 = at + directory.length;
  return concat(
    ...locals, directory,
    ...(large ? [record([4, 0x06064b50], [8, 44], [2, 45], [2, 45], [4, 0], [4, 0], [8, count], [8, count], [8, directory.length], [8, at]), record([4, 0x07064b50], [4, 0], [8, end64], [4, 1])] : []),
    record([4, 0x06054b50], [2, 0], [2, 0], [2, large ? 0xffff : count], [2, large ? 0xffff : count], [4, directorySize ?? (large ? 0xffffffff : directory.length)], [4, directoryAt ?? (large ? 0xffffffff : at)], [2, commentLength]), comment,
  );
}
