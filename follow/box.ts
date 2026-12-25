/** Runs inside a container that box.py starts. Reads a file from the pipe and answers with the Windows programs in it and their numbers. */
import { contentKind, extension, HEAD_BYTES } from "../src/kind.ts";
import { features } from "../src/pe.ts";
import { openZip } from "../src/zip.ts";

const LARGEST = 30 << 20; // the library judges no larger programs

/** The file itself or, from an archive, the largest program and the largest library. */
async function programs(file: Uint8Array<ArrayBuffer>): Promise<{ name: string; bytes: Uint8Array }[]> {
  const kind = contentKind(file.subarray(0, HEAD_BYTES), file.length);
  if (kind === "windows-program") return [{ name: "", bytes: file }];
  if (kind !== "zip") return [];
  const { entries } = await openZip(new Blob([file]), { entries: 10_000, bytes: 512 << 20 }), found = [];
  for (const ending of ["exe", "dll"]) {
    const [largest] = entries.filter((e) => extension(e.names[0]!) === ending && e.size <= LARGEST).sort((a, b) => b.size - a.size);
    const bytes = await largest?.read(LARGEST).catch(() => null);
    if (bytes && !largest!.broken) found.push({ name: largest!.names[0]!, bytes });
  }
  return found;
}

const answer = [];
for (const { name, bytes } of await programs(await Bun.stdin.bytes())) {
  const numbers = features(bytes);
  if (numbers) answer.push({ name, size: bytes.length, sha256: new Bun.CryptoHasher("sha256").update(bytes).digest("hex"), numbers: Buffer.from(numbers.buffer).toString("base64") });
}
await Bun.write(Bun.stdout, JSON.stringify(answer));
