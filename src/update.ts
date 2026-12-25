/** Keeps a copy of the newest model on a server (Node.js or Bun). Browsers load that copy, and never this file. */
import { createPublicKey, randomUUID, verify } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { type Model, unpackModel } from "./model.ts";

export interface UpdateOptions {
  /** The file to keep up to date. Serve it, and give its address to scanFile() as `model`. */
  to: string;
  /** Where the newest signed model is. */
  from: string | URL;
  /** Whose models to accept: Ed25519 public keys (base64url). Once a model signed with a later one is in place, the earlier ones no longer count. So never take one off the list. */
  keys: readonly string[];
  /** Milliseconds for the download. */
  timeout?: number;
}

export interface UpdateResult {
  /** Whether the file has changed. */
  updated: boolean;
  /** The model in use now, and until when it knows malware. Missing if there is none. */
  serial?: number;
  knowsUntil?: string;
  /** Why the model on offer was not taken. The file may still have changed: if the model that came with this version is newer than the one in the file, it takes its place. */
  problem?: string;
}

interface Found { packed: Uint8Array; model: Model }

const SIGNATURE = 64, MAX_BYTES = 4 << 20;
const open = async (packed: Uint8Array): Promise<Found> => ({ packed, model: await unpackModel(packed) });
const nothing = () => undefined;

/** Call this once a day. It does not throw: what went wrong is in the result. */
export async function updateModel({ to, from, keys, timeout = 60_000 }: UpdateOptions): Promise<UpdateResult> {
  let problem: string | undefined, updated = false;
  const failed = (e: unknown) => { problem ??= e instanceof Error ? e.message : String(e); return undefined; };
  const offered = await offer(from, keys, timeout).catch(failed), bundled = await came().catch(nothing);
  // The file is read only now, because another update may have ended during the download.
  const file = await readFile(to).catch(nothing), there = file && await open(file).catch(nothing);
  let best = there;
  if (bundled && (!best || isOlder(best.model, bundled.model))) best = bundled;
  if (offered) {
    if (best && isOlder(offered.model, best.model)) failed(`Model ${offered.model.serial} is older than model ${best.model.serial}`);
    else best = offered;
  }
  if (best && !file?.equals(best.packed)) {
    try {
      await replace(to, best.packed);
      updated = true;
    } catch (e) {
      failed(e);
      best = there ?? bundled;
    }
  }
  return { updated, ...best && { serial: best.model.serial, knowsUntil: best.model.knowsUntil }, ...problem !== undefined && { problem } };
}

/** The model that came with this version. A server that was built into one file may have left it behind. */
async function came(): Promise<Found> {
  return open(await readFile(new URL("./model.bin", import.meta.url)));
}

async function offer(from: string | URL, keys: readonly string[], timeout: number): Promise<Found> {
  const signed = await download(from, timeout), key = signer(signed, keys), found = await open(signed.subarray(SIGNATURE));
  if (found.model.key !== key) throw new Error(`Signed with key ${key}, but it says ${found.model.key}`);
  return found;
}

/** In one step, so that nobody is ever served half a file. */
async function replace(to: string, packed: Uint8Array): Promise<void> {
  const temporary = `${to}.${randomUUID()}`;
  try {
    await writeFile(temporary, packed);
    await rename(temporary, to);
  } finally { await rm(temporary, { force: true }); }
}

/** A later key beats any serial number. Otherwise a stolen key could sign a number so high that nothing would ever replace it. */
function isOlder(a: Model, b: Model): boolean {
  return a.key === b.key ? a.serial < b.serial : a.key < b.key;
}

/** The number of the key that signed the file, counted from 1. */
function signer(signed: Uint8Array, keys: readonly string[]): number {
  // All keys are read first, so that a mistake in the spare one is noticed before it is needed.
  const read = keys.map((x, i) => {
    try { return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" }); } catch { throw new Error(`Key ${i + 1} is not an Ed25519 public key`); }
  });
  const signature = signed.subarray(0, SIGNATURE), packed = signed.subarray(SIGNATURE), i = read.findIndex((key) => verify(null, packed, key, signature));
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
