import { afterAll, beforeEach, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, open, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { release } from "../scripts/release.ts";
import { unpackModel } from "../src/model.ts";
import { updateModel, type UpdateOptions } from "../src/update.ts";

const pair = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, x: publicKey.export({ format: "jwk" }).x! };
};
const usual = pair(), spare = pair(), stranger = pair(), keys = [usual.x, spare.x];
const bundled = await Bun.file(new URL("../src/model.bin", import.meta.url)).bytes();
const make = (serial: number, changes: Partial<Parameters<typeof release>[1]> = {}) => release(bundled, { serial, key: 1, made: "2027-01-03", privateKey: usual.privateKey, ...changes });

let answer: () => Response | Promise<Response>;
const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => answer() });
const offer = (file: Uint8Array) => { answer = () => new Response(file as Uint8Array<ArrayBuffer>); };
const root = await mkdtemp(join(tmpdir(), "file-scan-"));
afterAll(async () => { await server.stop(true); await rm(root, { recursive: true }); });

let folder: string, to: string;
beforeEach(async () => { folder = await mkdtemp(join(root, "site-")); to = join(folder, "model.bin"); });
const update = (options: Partial<UpdateOptions> = {}) => updateModel({ to, from: server.url, keys, ...options });
const serial = async () => (await unpackModel(await readFile(to))).serial;

test("puts a newer model in place, and writes nothing when there is none", async () => {
  offer(make(2));
  expect(await update()).toEqual({ updated: true, serial: 2, knowsUntil: "2024-10-18" });
  expect(await serial()).toBe(2);
  expect(await update()).toEqual({ updated: false, serial: 2, knowsUntil: "2024-10-18" });
  offer(make(3));
  expect(await update()).toMatchObject({ updated: true, serial: 3 });
  expect(await readdir(folder)).toEqual(["model.bin"]);
});

test("puts a model where there is none, even if it is the one that came with this version", async () => {
  offer(make(1));
  expect(await update()).toMatchObject({ updated: true, serial: 1 });
});

test("the file it writes is the one that browsers read", async () => {
  offer(make(2));
  await update();
  const { serial, key, made, ...rest } = await unpackModel(await readFile(to)), { serial: _, key: __, made: ___, ...same } = await unpackModel(bundled);
  expect([serial, key, made]).toEqual([2, 1, "2027-01-03"]);
  expect(rest).toEqual(same);
});

test("refuses everything else, and leaves the model as it is", async () => {
  offer(make(5));
  await update();
  const before = await readFile(to), good = make(6), flipped = (at: number) => { const b = Buffer.from(good); b[at]! ^= 1; return b; };
  let megabytes = 0;
  const refused: Record<string, Uint8Array | typeof answer> = {
    "a changed signature": flipped(10), "a changed model": flipped(good.length - 9), "a changed header": flipped(80),
    "half of it": good.subarray(0, good.length >> 1), "one byte less": good.subarray(0, -1), "one byte more": Buffer.concat([good, Buffer.alloc(1)]), "only a signature": good.subarray(0, 64), "nothing": new Uint8Array(),
    "an older model": make(4), "a stranger's model": make(6, { privateKey: stranger.privateKey }), "a model of another kind": make(6, { format: 2 as never }),
    "an unsigned model": Bun.gzipSync(bundled), "a page": new TextEncoder().encode("<!doctype html><title>Sign in</title>".padEnd(5000)),
    "an error": () => new Response(good as Uint8Array<ArrayBuffer>, { status: 404 }),
    "more than any model": () => new Response(new ReadableStream({ pull(c) { megabytes++; c.enqueue(new Uint8Array(1 << 20)); } })),
    "an answer that never ends": () => new Response(new ReadableStream({ start(c) { c.enqueue(good.subarray(0, 1000)); } })),
  };
  for (const [what, file] of Object.entries(refused)) {
    if (typeof file === "function") answer = file; else offer(file);
    const result = await update({ timeout: 700 });
    expect(result, what).toMatchObject({ updated: false, serial: 5, problem: expect.any(String) });
    expect(before.equals(await readFile(to)), what).toBeTrue();
  }
  expect(megabytes).toBeLessThan(40); // it stops asking for more
  expect(await update({ from: "http://127.0.0.1:1/" })).toMatchObject({ updated: false, serial: 5, problem: expect.any(String) });
  expect(await readdir(folder)).toEqual(["model.bin"]);
  offer(good);
  expect(await update()).toMatchObject({ updated: true, serial: 6 });
});

test("the model that came with this version takes the place of an older one, or of none", async () => {
  for (const [offered, problem] of [[make(0), "older"], [new Uint8Array(9), "signature"]] as const) for (const there of [undefined, make(0).subarray(64), new Uint8Array(100)]) {
    offer(offered);
    await (there ? writeFile(to, there) : rm(to, { force: true }));
    expect(await update()).toEqual({ updated: true, serial: 1, knowsUntil: "2024-10-18", problem: expect.stringContaining(problem) });
    expect((await readFile(to)).equals(bundled)).toBeTrue();
    expect(await update()).toMatchObject({ updated: false, serial: 1, problem: expect.stringContaining(problem) });
  }
  expect(await readdir(folder)).toEqual(["model.bin"]);
});

test("a slow download does not replace what came in the meantime", async () => {
  for (const [slow, quick] of [[make(5), make(6)], [make(1e12), make(7, { key: 2, privateKey: spare.privateKey })]] as const) {
    const end = Promise.withResolvers<void>();
    answer = async () => { await end.promise; return new Response(slow as Uint8Array<ArrayBuffer>); };
    const first = update();
    await Bun.sleep(20);
    offer(quick);
    expect(await update()).toMatchObject({ updated: true });
    end.resolve();
    expect(await first).toMatchObject({ updated: false, problem: expect.stringContaining("older") });
    expect((await readFile(to)).equals(quick.subarray(64))).toBeTrue();
  }
});

test("does without the model that came with it, which a server built into one file has left behind", async () => {
  const built = await Bun.build({ entrypoints: [new URL("../src/update.ts", import.meta.url).pathname], target: "node", outdir: join(folder, "built") });
  const { updateModel: update } = await import(built.outputs[0]!.path) as typeof import("../src/update.ts");
  offer(new Uint8Array(9));
  expect(await update({ to, from: server.url, keys })).toEqual({ updated: false, problem: expect.stringContaining("signature") });
  offer(make(2));
  expect(await update({ to, from: server.url, keys })).toEqual({ updated: true, serial: 2, knowsUntil: "2024-10-18" });
  offer(new Uint8Array(9));
  expect(await update({ to, from: server.url, keys })).toMatchObject({ updated: false, serial: 2, problem: expect.any(String) });
});

test("a mistake in the spare key is noticed before that key is needed", async () => {
  offer(make(2));
  for (const mistake of [spare.x.slice(1), `${spare.x}A`, ""]) expect(await update({ keys: [usual.x, mistake] })).toMatchObject({ serial: 1, problem: "Key 2 is not an Ed25519 public key" });
  expect(await update()).toMatchObject({ updated: true, serial: 2 });
});

test("the spare key ends the usual one, whatever a thief has signed with it", async () => {
  offer(make(1e12)); // with the stolen key
  expect(await update()).toMatchObject({ updated: true, serial: 1e12 });
  offer(make(7, { key: 2, privateKey: spare.privateKey }));
  expect(await update()).toMatchObject({ updated: true, serial: 7 });
  offer(make(2e12));
  expect(await update()).toMatchObject({ updated: false, serial: 7, problem: expect.any(String) });
  offer(make(2e12, { key: 2 })); // claims to be signed with the spare key
  expect(await update()).toMatchObject({ updated: false, serial: 7, problem: expect.any(String) });
  offer(make(8, { key: 2, privateKey: spare.privateKey }));
  expect(await update()).toMatchObject({ updated: true, serial: 8 });
});

test("repairs a damaged file, even if it still looks like the same model", async () => {
  offer(make(5));
  for (const damaged of [new Uint8Array(), new TextEncoder().encode("half a mod"), Buffer.from(bundled).fill(7, 200_000, 200_100)]) {
    await writeFile(to, damaged);
    expect(await update()).toMatchObject({ updated: true, serial: 5 });
  }
  await writeFile(to, Buffer.from(Bun.gunzipSync(await readFile(to))).fill(7, 200_000, 200_100));
  expect(await serial()).toBe(5);
  expect(await update()).toMatchObject({ updated: true, serial: 5 });
  expect((await readFile(to)).equals(make(5).subarray(64))).toBeTrue();
});

test("gives a reason when it cannot write, and leaves nothing behind", async () => {
  offer(make(2));
  expect(await update({ to: join(folder, "nowhere", "model.bin") })).toMatchObject({ updated: false, serial: 1, problem: expect.stringContaining("ENOENT") });
  expect(await update({ to: folder })).toMatchObject({ updated: false, problem: expect.any(String) });
  expect(await readdir(folder)).toEqual([]);
  offer(make(0));
  expect(await update({ to: join(folder, "nowhere", "model.bin") })).toMatchObject({ updated: false, serial: 1, problem: expect.stringContaining("older") });
  expect((await readdir(root)).filter((name) => !name.startsWith("site-"))).toEqual([]);
  expect((await readdir(root)).filter((name) => name.includes("."))).toEqual([]);
});

test("several at once do not disturb each other", async () => {
  offer(make(2));
  const results = await Promise.all(Array.from({ length: 8 }, () => update()));
  expect(results.every((r) => r.serial === 2 && !r.problem)).toBeTrue();
  expect((await readFile(to)).equals(make(2).subarray(64))).toBeTrue();
  expect(await readdir(folder)).toEqual(["model.bin"]);
});

test("whoever is reading the file while it is replaced gets all of the old one", async () => {
  offer(make(2));
  await update();
  const old = await readFile(to), reader = await open(to);
  try {
    const { buffer, bytesRead } = await reader.read(Buffer.alloc(1000), 0, 1000, 0);
    offer(make(3));
    expect(await update()).toMatchObject({ updated: true });
    const rest = Buffer.alloc(old.length);
    const more = await reader.read(rest, 0, rest.length, bytesRead);
    expect(Buffer.concat([buffer, rest.subarray(0, more.bytesRead)]).equals(old)).toBeTrue();
  } finally { await reader.close(); }
  expect(await serial()).toBe(3);
});

test("works as a command", async () => {
  const run = async (...args: string[]) => {
    const p = Bun.spawn([process.execPath, new URL("../src/cli.ts", import.meta.url).pathname, ...args], { stdout: "pipe", stderr: "pipe" });
    return { said: await new Response(p.stdout).text(), complained: await new Response(p.stderr).text(), code: await p.exited };
  };
  let dashed = pair();
  while (!dashed.x.startsWith("-")) dashed = pair(); // one key in 64, and options begin like this, too
  const args = [to, "--from", server.url.href, `--key=${dashed.x}`, `--key=${spare.x}`], good = make(2, { privateKey: dashed.privateKey });
  offer(good);
  expect(await run(...args)).toEqual({ said: "Updated to model 2, which knows malware until 2024-10-18\n", complained: "", code: 0 });
  expect(await run(...args)).toEqual({ said: "Up to date with model 2, which knows malware until 2024-10-18\n", complained: "", code: 0 });
  offer(new Uint8Array(100));
  expect(await run(...args)).toMatchObject({ said: "", complained: expect.stringMatching(/^Still model 2, which knows malware until 2024-10-18\. .+\n$/), code: 1 });
  await rm(to);
  expect(await run(...args)).toMatchObject({ said: "Updated to model 1, which knows malware until 2024-10-18\n", complained: expect.stringMatching(/signature.+\n$/), code: 1 });
  expect(await run(to)).toMatchObject({ said: "", complained: expect.stringContaining("--key=<public key>"), code: 2 });
});
