/** bun follow/score.ts <model.bin> <numbers.f32> <scores.f64>: scores the numbers of programs with the code and the file that are published. */
import { score, unpackModel } from "../src/model.ts";
import { VECTOR_LENGTH } from "../src/pe.ts";

const [model, numbers, out] = process.argv.slice(2) as [string, string, string], AT_ONCE = 1000;
const loaded = await unpackModel(await Bun.file(model).bytes()), file = Bun.file(numbers), row = VECTOR_LENGTH * 4, scores = new Float64Array(file.size / row);
for (let i = 0; i < scores.length; i += AT_ONCE) {
  const x = new Float32Array(await file.slice(i * row, (i + AT_ONCE) * row).arrayBuffer());
  for (let j = 0; j * VECTOR_LENGTH < x.length; j++) scores[i + j] = score(loaded, x.subarray(j * VECTOR_LENGTH, (j + 1) * VECTOR_LENGTH));
}
await Bun.write(out, scores);
