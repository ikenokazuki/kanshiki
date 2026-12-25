/**
 * The model: 900 small decision trees whose answers are added up. A higher sum means more like known malware.
 *
 * model.bin holds a JSON header, then thresholds, tree starts, entries, and which feature each threshold belongs to.
 */
export interface Header {
  /** How this file is laid out, and what the numbers of a program mean (pe.ts). */
  format: 1;
  trees: number;
  entries: number;
  thresholds: number;
  features: number;
  scale: number;
  /** Programs above this score are reported. Set together with the trees, before the accuracy is measured (docs/ACCURACY.md). */
  line: number;
  /** Rises with every release. */
  serial: number;
  /** The number of the key that signs it: see update.ts. */
  key: number;
  made: string;
  /** Malware that appeared later was not learned. To be exact, the day of the 500th newest malicious file. */
  knowsUntil: string;
}

export interface Model extends Pick<Header, "scale" | "line" | "serial" | "key" | "made" | "knowsUntil"> {
  thresholds: Float32Array;
  /** For each threshold, the feature it is compared with. */
  features: Uint16Array;
  starts: Uint32Array;
  /** In a branch: the number of the threshold. In a leaf: the value to add. */
  entries: Uint16Array;
  leaves: Int16Array;
  /** In a branch: how far to jump when the value is above the threshold. In a leaf: 0. */
  jumps: Uint8Array;
}

export async function unpackModel(packed: Uint8Array): Promise<Model> {
  // Shipped compressed. Some servers undo that on the way, so look instead of assuming.
  const b = packed[0] === 0x1f && packed[1] === 0x8b
    ? new Uint8Array(await new Response(new Blob([packed as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer())
    : new Uint8Array(packed); // not slice(), which does not copy a Buffer
  const headerLength = new DataView(b.buffer).getUint32(0, true);
  const header = JSON.parse(new TextDecoder().decode(b.subarray(4, 4 + headerLength))) as Header;
  if (header.format !== 1 || !Number.isFinite(header.line)) throw new Error("This version cannot read the model");
  let at = 4 + headerLength;
  const take = <T>(Type: { new(b: ArrayBuffer, at: number, n: number): T; BYTES_PER_ELEMENT: number }, n: number) => {
    const array = new Type(b.buffer, at, n);
    at += n * Type.BYTES_PER_ELEMENT;
    return array;
  };
  const thresholds = take(Float32Array, header.thresholds), starts = take(Uint32Array, header.trees), entries = take(Uint16Array, header.entries);
  const used = take(Uint16Array, header.features), counts = take(Uint16Array, header.features), jumps = take(Uint8Array, header.entries);
  const features = new Uint16Array(header.thresholds);
  let next = 0;
  used.forEach((feature, i) => { features.fill(feature, next, next += counts[i]!); });
  const { scale, line, serial, key, made, knowsUntil } = header;
  return { thresholds, features, starts, entries, leaves: new Int16Array(entries.buffer, entries.byteOffset, entries.length), jumps, scale, line, serial, key, made, knowsUntil };
}

export function score(model: Model, vector: Float32Array): number {
  const { thresholds, features, starts, entries, leaves, jumps } = model;
  let sum = 0;
  for (let i of starts) {
    for (let jump; (jump = jumps[i]!); ) {
      const t = entries[i]!;
      i += vector[features[t]!]! <= thresholds[t]! ? 1 : 1 + jump;
    }
    sum += leaves[i]!;
  }
  return sum * model.scale;
}
