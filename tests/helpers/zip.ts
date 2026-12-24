/** Builds ZIP archives, correct ones and ones that lie. */
import { deflateRawSync } from "node:zlib";
import { ascii, concat } from "./pe.ts";

export interface File {
  name: string | Uint8Array;
  data?: Uint8Array;
  /** 0 stores, 8 packs. Any other number is only claimed. */
  method?: number;
  flags?: number;
  /** What the archive claims, where it differs from the truth. */
  claims?: { size?: number; localName?: string; localFlags?: number };
  extra?: Uint8Array;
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

export function buildZip(files: File[], { before = 0, large = false, comment = "", count = files.length } = {}): Uint8Array<ArrayBuffer> {
  const locals: Uint8Array[] = [], central: Uint8Array[] = [];
  let at = before; // for archives whose places count the data in front of them
  for (const { name, data = new Uint8Array(), method = 8, flags = 0, claims = {}, extra = new Uint8Array() } of files) {
    const raw = typeof name === "string" ? utf8(name) : name, localName = claims.localName === undefined ? raw : utf8(claims.localName);
    const packed = method === 8 ? new Uint8Array(deflateRawSync(data)) : data, size = claims.size ?? data.length;
    const local = concat(record([4, 0x04034b50], [2, 20], [2, claims.localFlags ?? flags], [2, method], [4, 0], [4, 0], [4, packed.length], [4, size], [2, localName.length], [2, 0]), localName, packed);
    const all = large ? concat(record([2, 1], [2, 24], [8, size], [8, packed.length], [8, at]), extra) : extra, max = 0xffffffff;
    central.push(concat(
      record([4, 0x02014b50], [2, 20], [2, 20], [2, flags], [2, method], [4, 0], [4, 0], [4, large ? max : packed.length], [4, large ? max : size]),
      record([2, raw.length], [2, all.length], [2, 0], [2, 0], [2, 0], [4, 0], [4, large ? max : at]), raw, all,
    ));
    locals.push(local);
    at += local.length;
  }
  const directory = concat(...central), end64 = at + directory.length;
  return concat(
    ...locals, directory,
    ...(large ? [record([4, 0x06064b50], [8, 44], [2, 45], [2, 45], [4, 0], [4, 0], [8, count], [8, count], [8, directory.length], [8, at]), record([4, 0x07064b50], [4, 0], [8, end64], [4, 1])] : []),
    record([4, 0x06054b50], [2, 0], [2, 0], [2, large ? 0xffff : count], [2, large ? 0xffff : count], [4, large ? 0xffffffff : directory.length], [4, large ? 0xffffffff : at], [2, comment.length]), ascii(comment),
  );
}
