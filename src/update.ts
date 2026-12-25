/** Keeps a copy of the newest model on a server (Node.js or Bun). Browsers load that copy, and never this file. */
import { createPublicKey, randomUUID, verify } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { type Model, unpackModel } from "./model.ts";

export interface UpdateOptions {
  /** The file to keep up to date. Serve it, and give its address to scanFile() as `model`. */
  to: string;
  /** Where the newest signed model is. */
  from: string | URL;
  /** Whose models to accept: Ed25519 public keys (base64url). Once a model signed with a later one is in place, the earlier ones no longer count. */
  keys: readonly string[];
  /** Milliseconds for the download. */
  timeout?: number;
}

export interface UpdateResult {
  /** Whether the file has changed. */
  updated: boolean;
  /** The model in use now, and until when it knows malware. */
  serial: number;
  knowsUntil: string;
  /** Why there is no newer model. The file is then as it was. */
  problem?: string;
}

const SIGNATURE = 64, MAX_BYTES = 4 << 20;

/** Call this once a day. It does not throw: what went wrong is in the result. */
export async function updateModel({ to, from, keys, timeout = 60_000 }: UpdateOptions): Promise<UpdateResult> {
  const bundled = await unpackModel(await readFile(new URL("./model.bin", import.meta.url)));
  const file = await readFile(to).catch(() => null), there = file && await unpackModel(file).catch(() => null), inUse = there ?? bundled;
  try {
    const signed = await download(from, timeout), packed = signed.subarray(SIGNATURE), key = signer(signed, keys);
    const next = await unpackModel(packed);
    if (next.key !== key) throw new Error(`Signed with key ${key}, but it says ${next.key}`);
    for (const known of [bundled, there]) if (known && isOlder(next, known)) throw new Error(`Model ${next.serial} is older than model ${known.serial}`);
    if (file?.equals(packed)) return { updated: false, serial: next.serial, knowsUntil: next.knowsUntil };
    // In one step, so that nobody is ever served half a file.
    const temporary = `${to}.${randomUUID()}`;
    try {
      await writeFile(temporary, packed);
      await rename(temporary, to);
    } finally { await rm(temporary, { force: true }); }
    return { updated: true, serial: next.serial, knowsUntil: next.knowsUntil };
  } catch (e) {
    return { updated: false, serial: inUse.serial, knowsUntil: inUse.knowsUntil, problem: e instanceof Error ? e.message : String(e) };
  }
}

/** A later key beats any serial number. Otherwise a stolen key could sign a number so high that nothing would ever replace it. */
function isOlder(a: Model, b: Model): boolean {
  return a.key === b.key ? a.serial < b.serial : a.key < b.key;
}

/** The number of the key that signed the file, counted from 1. */
function signer(signed: Uint8Array, keys: readonly string[]): number {
  const signature = signed.subarray(0, SIGNATURE), packed = signed.subarray(SIGNATURE);
  const i = keys.findIndex((x) => verify(null, packed, createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" }), signature));
  if (i < 0) throw new Error("The signature is not from any of the keys");
  return i + 1;
}

async function download(from: string | URL, timeout: number): Promise<Uint8Array> {
  const response = await fetch(from, { signal: AbortSignal.timeout(timeout) });
  if (!response.ok) throw new Error(`${from} answered ${response.status}`);
  const parts: Uint8Array[] = [];
  let length = 0;
  for await (const part of response.body ?? []) {
    if ((length += part.length) > MAX_BYTES) throw new Error(`${from} is too large to be a model`);
    parts.push(part);
  }
  return Buffer.concat(parts);
}
