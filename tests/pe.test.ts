import { describe, expect, test } from "bun:test";
import { features } from "../src/pe.ts";
import expected from "./fixtures/features.json" with { type: "json" };
import { ascii, buildPe, concat, EXAMPLES } from "./helpers/pe.ts";

describe("features", () => {
  // The fixture was computed with the code the accuracy was measured with. A difference means the published accuracy no longer holds.
  for (const [name, program] of Object.entries(EXAMPLES)) {
    test(`gives the numbers the model was measured with: ${name}`, () => {
      const vector = features(program)!, wanted = expected[name as keyof typeof expected].features as Record<string, number>;
      expect(Object.fromEntries(Object.keys(wanted).map((i) => [i, vector[Number(i)]]))).toEqual(wanted);
    });
  }

  test("refuses what Windows would not start", () => {
    expect(features(ascii("MZ is how this text begins, and it goes on for more than sixty-four bytes."))).toBeNull();
    expect(features(new Uint8Array())).toBeNull();
    expect(features(buildPe().subarray(0, 100))).toBeNull();
  });

  test("reads bytes that several sections share, but not without end", () => {
    const shared = (count: number) => {
      const b = concat(buildPe({ sections: Array.from({ length: count }, () => ({ name: "", data: new Uint8Array() })) }), new Uint8Array(100_000)), view = new DataView(b.buffer);
      for (let i = 0; i < count; i++) { view.setUint32(64 + 24 + 224 + 40 * i + 16, 100_000, true); view.setUint32(64 + 24 + 224 + 40 * i + 20, 0x200, true); }
      return features(b);
    };
    expect(shared(8)).not.toBeNull();
    expect(shared(40)).toBeNull();
  });

  test("survives a program cut at any place", () => {
    const whole = EXAMPLES.WORDY;
    for (let n = 0; n < whole.length; n += 7) features(whole.subarray(0, n));
  });

  test("survives any single damaged byte in the headers", () => {
    const whole = EXAMPLES.SUSPICIOUS;
    for (let at = 0; at < 600; at++) for (const value of [0, 0x7f, 0xff]) {
      const damaged = whole.slice(0, 4096);
      damaged[at] = value;
      features(damaged);
    }
  });
});
