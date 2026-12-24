import { expect, test } from "bun:test";
import { score, THRESHOLD, unpackModel } from "../src/model.ts";
import { features } from "../src/pe.ts";
import expected from "./fixtures/features.json" with { type: "json" };
import { EXAMPLES } from "./helpers/pe.ts";

const file = new Uint8Array(await Bun.file(new URL("../src/model.bin", import.meta.url)).arrayBuffer());
const model = await unpackModel(file);

test("is the model whose accuracy was measured", () => {
  expect(new Bun.CryptoHasher("sha256").update(file).digest("hex")).toBe("c9ccbabaf76a8b323a15e926fba79d521024d32abda1a31e8117b5e0594ad438");
  expect(THRESHOLD).toBe(1.8389);
});

test("gives the scores it was measured with", () => {
  for (const [name, program] of Object.entries(EXAMPLES)) {
    expect(score(model, features(program)!)).toBe(expected[name as keyof typeof expected].score);
  }
  expect(expected.ORDINARY.score).toBeLessThan(THRESHOLD);
  expect(expected.SUSPICIOUS.score).toBeGreaterThan(THRESHOLD);
});

test("reads the model whether or not the server has already unpacked it", async () => {
  expect(await unpackModel(Bun.gzipSync(file))).toEqual(model);
});

test("reads the model from a Buffer, which can be a view into something larger", async () => {
  const shared = Buffer.concat([Buffer.alloc(12), file]).subarray(12);
  expect(await unpackModel(shared)).toEqual(model);
});

test("refuses a file that is not a model", async () => {
  await expect(unpackModel(new TextEncoder().encode("<!doctype html><title>Not found</title>"))).rejects.toThrow();
  await expect(unpackModel(new Uint8Array())).rejects.toThrow();
  await expect(unpackModel(file.subarray(0, 100_000))).rejects.toThrow();
});
