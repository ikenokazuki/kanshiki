/** Makes a release of a model: what is new in its header. */
import type { Header } from "../src/model.ts";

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
