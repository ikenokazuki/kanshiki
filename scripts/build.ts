/** Writes dist/: what is published. */
import { rm } from "node:fs/promises";
import { $ } from "bun";

process.chdir(`${import.meta.dir}/..`);
await rm("dist", { recursive: true, force: true });
const entries = (...names: string[]) => names.map((name) => `src/${name}.ts`);
await Bun.build({ entrypoints: entries("index", "worker", "core", "messages"), outdir: "dist", target: "browser", minify: true });
await Bun.build({ entrypoints: entries("update", "cli"), outdir: "dist", target: "node" }); // for servers, where people may want to read what fetches things
await Bun.write("dist/model.bin", Bun.gzipSync(await Bun.file("src/model.bin").bytes(), { level: 9 }));
await $`tsc -p tsconfig.build.json`;

// What every visitor loads, and what is added when there is a program to judge.
const packed = async (file: string) => { const b = await Bun.file(file).bytes(); return b[0] === 0x1f ? b.length : Bun.gzipSync(b, { level: 9 }).length; };
const always = await packed("dist/index.js") + await packed("dist/worker.js"), all = always + await packed("dist/model.bin");
console.log(`compressed: ${(always / 1000).toFixed(1)} KB, with the model ${(all / 1000).toFixed(1)} KB`);
if (always > 26_000 || all > 400_000) throw new Error("dist/ is larger than promised (26 KB, 400 KB)");
