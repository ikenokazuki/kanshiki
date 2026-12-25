/** bun follow/speed.ts <model.bin>: how many seconds it takes to judge a program of 10 MB. */
import { score, unpackModel } from "../src/model.ts";
import { features } from "../src/pe.ts";
import { buildPe, concat, noise, ORDINARY } from "../tests/helpers/pe.ts";

const model = await unpackModel(await Bun.file(process.argv[2]!).bytes()), program = concat(buildPe(ORDINARY), noise(10e6));
const seconds = [1, 2, 3].map(() => {
  const start = performance.now();
  score(model, features(program)!);
  return (performance.now() - start) / 1000;
});
console.log(Math.min(...seconds));
