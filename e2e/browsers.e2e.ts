import { execFile } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { expect, type Page, test } from "@playwright/test";
import { release } from "../scripts/release.ts";
import type { ScanFileOptions } from "../src/index.ts";
import type { Report } from "../src/scan.ts";
import { ascii, concat, EXAMPLES, noise } from "../tests/helpers/pe.ts";
import { buildZip, type File } from "../tests/helpers/zip.ts";

type Options = Omit<ScanFileOptions, "signal"> & { abortAfter?: number };
const expected = JSON.parse(readFileSync(new URL("../tests/fixtures/features.json", import.meta.url), "utf8")) as Record<string, { score: number; features: Record<string, number> }>;
const ordinary = EXAMPLES.ORDINARY, suspicious = EXAMPLES.SUSPICIOUS;

/** Scans in the page. An error comes back as its text. */
async function scan(page: Page, data: Uint8Array, options: Options): Promise<Report & { ms: number }> {
  const result = await page.evaluate(async ({ base64, options: { abortAfter, ...options } }) => {
    const { scanFile } = window as unknown as { scanFile: (file: Blob, o: ScanFileOptions) => Promise<Report> };
    const file = await (await fetchBase64(base64)), t = performance.now();
    try { return { ...await scanFile(file, { ...options, ...(abortAfter === undefined ? {} : { signal: AbortSignal.timeout(abortAfter) }) }), ms: performance.now() - t }; } catch (e) { return { error: String(e) }; }
    function fetchBase64(text: string) { return new Blob([Uint8Array.from(atob(text), (c) => c.charCodeAt(0))]); }
  }, { base64: Buffer.from(data).toString("base64"), options });
  if ("error" in result) throw new Error(result.error);
  return result;
}
const asked = async (page: Page) => await (await page.request.get("/asked")).json() as string[];

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await page.waitForFunction(() => "ready" in window);
  await asked(page);
});

test("judges as measured", async ({ page }) => {
  for (const [name, program] of Object.entries(EXAMPLES)) {
    const { features, score } = expected[name]!;
    const got = await page.evaluate(async ({ bytes, wanted }) => {
      const { numbers } = window as unknown as { numbers: typeof import("./numbers.ts") };
      const vector = numbers.features(Uint8Array.from(bytes))!, model = await numbers.unpackModel(new Uint8Array(await (await fetch("/dist/model.bin")).arrayBuffer()));
      return { features: Object.fromEntries(wanted.map((i) => [i, vector[Number(i)]!])), score: numbers.score(model, vector) };
    }, { bytes: [...program], wanted: Object.keys(features) });
    expect(got).toEqual({ features, score });
  }
});

test("finds the same as elsewhere, and asks only its own server", async ({ page }) => {
  expect(await scan(page, ascii("hello"), { name: "a.txt" })).toMatchObject({ verdict: "nothing-found", findings: [], unchecked: [] });
  expect(await asked(page)).toEqual(["/dist/worker.js"]);

  const inner = buildZip([{ name: "請求書.pdf.exe", data: suspicious }, { name: "b.dll", data: ordinary }]);
  const report = await scan(page, buildZip([{ name: "a.txt", data: ascii("hello") }, { name: "inner.zip", data: inner }, { name: "secret.js", data: noise(20), flags: 1 }, { name: "c.7z", data: ascii("7z\xbc\xaf\x27\x1c......") }]), { name: "mail.zip" });
  expect(report).toMatchObject({
    verdict: "threat",
    findings: [
      { code: "disguised", path: ["mail.zip", "inner.zip", "請求書.pdf.exe"], count: 1 }, { code: "suspicious-program", path: ["mail.zip", "inner.zip", "請求書.pdf.exe"], count: 1 },
      { code: "program", path: ["mail.zip", "inner.zip", "b.dll"], count: 1 }, { code: "script", path: ["mail.zip", "secret.js"], count: 1 },
    ],
    unchecked: [{ reason: "encrypted", path: ["mail.zip", "secret.js"], count: 1 }, { reason: "unsupported", path: ["mail.zip", "c.7z"], count: 1 }],
  });
  expect((await asked(page)).filter((path) => path !== "/dist/worker.js")).toEqual(["/dist/model.bin"]);
  expect(await page.evaluate((r) => (window as unknown as { describe: typeof import("../src/messages.ts").describe }).describe(r, "ja").title, report)).toContain("開かないでください");
});

test("gives the same in Node.js", async () => {
  const { scan, unpackModel } = await import(new URL("../dist/core.js", import.meta.url).href) as typeof import("../src/core.ts");
  const model = async () => unpackModel(readFileSync(new URL("../dist/model.bin", import.meta.url)));
  const zip = buildZip([{ name: "a.dll", data: ordinary }, { name: "b.exe", data: suspicious }]);
  expect(await scan(new Blob([zip]), { name: "a.zip", model })).toMatchObject({ verdict: "threat", findings: [{ code: "suspicious-program", path: ["a.zip", "b.exe"] }, { code: "program", path: ["a.zip", "a.dll"] }], unchecked: [] });
});

test("the update command works in Node.js", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519"), folder = await mkdtemp(join(tmpdir(), "file-scan-")), to = join(folder, "model.bin");
  const signed = release(readFileSync(new URL("../src/model.bin", import.meta.url)), { serial: 2, key: 1, made: "2027-01-03", privateKey });
  const server = createServer((_, response) => { response.end(signed); }).listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const args = [fileURLToPath(new URL("../dist/cli.js", import.meta.url)), to, "--from", `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, `--key=${publicKey.export({ format: "jwk" }).x}`];
    expect((await promisify(execFile)("node", args)).stdout).toBe("Updated to model 2, which knows malware until 2024-10-18\n");
    expect(readFileSync(to).equals(signed.subarray(64))).toBe(true);
  } finally {
    server.close();
    await rm(folder, { recursive: true });
  }
});

test("falls back to the model that came with it, and says when there is none", async ({ page }) => {
  for (const model of ["/nowhere.bin", "/cut.bin", "/"]) expect(await scan(page, suspicious, { name: "a.exe", model })).toMatchObject({ verdict: "threat", findings: [{ code: "suspicious-program" }], unchecked: [] });
  for (const model of ["/silent.bin", "/slow.bin"]) expect(await scan(page, suspicious, { name: "a.exe", model, timeout: 6000 })).toMatchObject({ verdict: "threat", unchecked: [] });
  await page.request.get("/hide");
  for (const options of [{ model: "/nowhere.bin" }, {}]) expect(await scan(page, suspicious, { name: "a.exe", ...options })).toMatchObject({ verdict: "caution", unchecked: [{ reason: "no-model" }] });
});

test("works where a bundler drops the address of the module, if told where the files are", async ({ page }) => {
  expect(await page.evaluate(async (bytes) => {
    const { scanFile } = await import("/bundled.js" as string) as typeof import("../src/index.ts");
    return (await scanFile(new Blob([Uint8Array.from(bytes)]), { name: "a.exe", worker: "/dist/worker.js", model: "/dist/model.bin" })).verdict;
  }, [...suspicious])).toBe("threat");
});

test("damaged and lying archives end with a reason", async ({ page }) => {
  const zip = buildZip([{ name: "a.exe", data: suspicious }, { name: "b.txt", data: ascii("x".repeat(5000)) }]), damaged = zip.slice();
  damaged.fill(0xff, 40, 400);
  expect(await scan(page, damaged, { name: "a.zip" })).toMatchObject({ unchecked: [{ reason: "broken" }] });
  expect(await scan(page, zip.subarray(0, 300), { name: "a.zip" })).toMatchObject({ verdict: "threat", findings: [{ code: "suspicious-program", path: ["a.zip", "a.exe"] }], unchecked: [{ reason: "broken" }] });
});

test("a scan that hangs, is given up or cannot start does not stop the next one", async ({ page }) => {
  expect(await scan(page, ordinary, { name: "a.exe", worker: "/stuck.js", timeout: 100 })).toMatchObject({ verdict: "unchecked", unchecked: [{ reason: "timeout", path: ["a.exe"] }] });
  expect(await scan(page, ordinary, { name: "a.pdf.exe", worker: "/half.js", timeout: 100 })).toMatchObject({ verdict: "threat", findings: [{ code: "disguised" }], unchecked: [{ reason: "timeout", path: ["a.pdf.exe"] }] });
  await expect(scan(page, ordinary, { name: "a.exe", worker: "/stuck.js", abortAfter: 200 })).rejects.toThrow("TimeoutError");
  await expect(scan(page, ordinary, { name: "a.exe", worker: "/nowhere.js" })).rejects.toThrow("The scan worker failed");
  expect(await scan(page, ordinary, { name: "a.exe" })).toMatchObject({ verdict: "caution", findings: [{ code: "program" }], unchecked: [] });
});

test("giving up takes effect at once, even while other scans come first", async ({ page }) => {
  const first = scan(page, ordinary, { name: "a.exe", worker: "/stuck.js", timeout: 1000 }), start = performance.now();
  await expect(scan(page, ordinary, { name: "b.exe", abortAfter: 100 })).rejects.toThrow("TimeoutError");
  expect(performance.now() - start).toBeLessThan(2000);
  expect(await first).toMatchObject({ unchecked: [{ reason: "timeout" }] });
  expect(await scan(page, ordinary, { name: "c.exe" })).toMatchObject({ unchecked: [] });
});

test("is quick enough", async ({ page, browserName }) => {
  const program = await scan(page, concat(suspicious, noise(10e6)), { name: "a.exe" });
  const many = await scan(page, buildZip(Array.from({ length: 10_000 }, (_, i): File => ({ name: `${i}.txt`, data: ascii(`${i}`) }))), { name: "a.zip" });
  const bomb = await scan(page, buildZip([{ name: "a.txt", data: new Uint8Array(200e6) }]), { name: "a.zip" });
  console.log(`${browserName}: program of 10 MB ${program.ms.toFixed(0)} ms, archive of 10,000 files ${many.ms.toFixed(0)} ms, 200 MB packed into 200 KB ${bomb.ms.toFixed(0)} ms`);
  expect([program.unchecked, many.unchecked, bomb.unchecked]).toEqual([[], [], []]);
});
