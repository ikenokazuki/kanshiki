/** Makes a release of a model: gives it a number and signs it. The signature comes first, then the compressed model (see src/update.ts). */
import { createPrivateKey, type KeyObject, sign } from "node:crypto";
import { gzipSync } from "node:zlib";
import type { Header } from "../src/model.ts";

export function release(model: Uint8Array, { privateKey, ...changes }: Pick<Header, "serial" | "key" | "made"> & Partial<Header> & { privateKey: KeyObject }): Uint8Array {
  const packed = gzipSync(stamp(model, changes), { level: 9 });
  return Buffer.concat([sign(null, packed, privateKey), packed]);
}

export function stamp(model: Uint8Array, changes: { [K in keyof Header]?: Header[K] | undefined }): Uint8Array {
  const length = new DataView(model.buffer, model.byteOffset).getUint32(0, true), trees = model.subarray(4 + length);
  let header = JSON.stringify({ ...JSON.parse(new TextDecoder().decode(model.subarray(4, 4 + length))), ...changes });
  header += " ".repeat(-header.length & 3); // the numbers after it have to start at a multiple of four
  const stamped = new Uint8Array(4 + header.length + trees.length);
  new DataView(stamped.buffer).setUint32(0, header.length, true);
  stamped.set(new TextEncoder().encode(header), 4);
  stamped.set(trees, 4 + header.length);
  return stamped;
}

if (import.meta.main) {
  const [model, out, serial, key] = process.argv.slice(2), secret = process.env["SIGNING_KEY"];
  if (!model || !out || !secret || !(Number(serial) > 0) || !(Number(key) > 0)) throw new Error("Usage: SIGNING_KEY=<private key, PEM> bun scripts/release.ts <model.bin> <out> <serial> <number of the key>");
  await Bun.write(out, release(await Bun.file(model).bytes(), { serial: Number(serial), key: Number(key), made: new Date().toISOString().slice(0, 10), privateKey: createPrivateKey(secret) }));
}
