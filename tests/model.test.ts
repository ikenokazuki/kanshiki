import { expect, test } from "bun:test";
import { stamp } from "../scripts/release.ts";
import { score, unpackModel } from "../src/model.ts";
import { features } from "../src/pe.ts";
import expected from "./fixtures/features.json" with { type: "json" };
import { EXAMPLES } from "./helpers/pe.ts";

const file = new Uint8Array(await Bun.file(new URL("../src/model.bin", import.meta.url)).arrayBuffer());
const model = await unpackModel(file);

test("is the model whose accuracy was measured", () => {
  const trees = file.subarray(4 + new DataView(file.buffer).getUint32(0, true));
  expect(new Bun.CryptoHasher("sha256").update(trees).digest("hex")).toBe("8c0d4547e1fb1ad3abf145d2a99fe8176883613c5da51971de548ded0125fea0");
  expect(model).toMatchObject({ line: 1.8389, serial: 1, key: 1, made: "2026-12-25", knowsUntil: "2024-10-18" });
});

test("gives the scores it was measured with", () => {
  for (const [name, program] of Object.entries(EXAMPLES)) {
    expect(score(model, features(program)!)).toBe(expected[name as keyof typeof expected].score);
  }
  expect(expected.ORDINARY.score).toBeLessThan(model.line);
  expect(expected.SUSPICIOUS.score).toBeGreaterThan(model.line);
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

test("refuses a model that it would misread", async () => {
  await expect(unpackModel(stamp(file, { format: 2 as never }))).rejects.toThrow();
  await expect(unpackModel(stamp(file, { line: undefined }))).rejects.toThrow();
  await expect(unpackModel(stamp(file, { line: "0" as never }))).rejects.toThrow();
});

test("keeps the trees when the header changes, however long it gets", async () => {
  for (const knowsUntil of ["2027-01-01", "2027-01-01.", "2027-01-01..", "2027-01-01..."]) expect(await unpackModel(stamp(file, { serial: 1234, knowsUntil }))).toEqual({ ...model, serial: 1234, knowsUntil });
});
