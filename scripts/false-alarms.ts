/** Runs all rules, also those in testing, over a folder of ordinary web pages and SVG images. What they find there are false alarms. */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { extension } from "../src/kind.ts";
import { decodePage, matches, PAGES, readPage } from "../src/page.ts";
import { rules } from "../src/rules.ts";

/** The share of pages at which a rule, or all of them together, may be wrong. */
const ONE = 0.005, ALL = 0.01;

const folder = process.argv[2];
if (!folder) throw new Error("Usage: bun scripts/false-alarms.ts <folder with ordinary pages>");
const all = rules(), wrong = new Map(all.map((r) => [r.id, 0]));
let pages = 0, any = 0;
for (const name of readdirSync(folder, { recursive: true, encoding: "utf8" })) {
  const file = join(folder, name), xml = PAGES.get(extension(name));
  if (xml === undefined) continue;
  let hit: typeof all;
  try {
    if (!statSync(file).isFile()) continue;
    const page = readPage(decodePage(readFileSync(file)), xml);
    hit = all.filter((r) => matches(r.all, page));
  } catch (e) { console.log(`not read: ${name} (${e})`); continue; }
  pages++;
  if (hit.length) any++;
  for (const { id } of hit) { wrong.set(id, wrong.get(id)! + 1); console.log(`${id}: ${name}`); }
}
const share = (n: number, limit: number) => `${n} (${(100 * n / pages).toFixed(2)}%, allowed ${100 * limit}%)`;
console.log(`\n${pages} pages`);
for (const [id, n] of wrong) console.log(`${id}: ${share(n, ONE)}`);
console.log(`any rule: ${share(any, ALL)}`);
// A share says little about a few pages, so this can only be a first impression.
if (pages < 1000) console.log("Fewer than 1,000 pages are too few to publish a rule.");
if (any > ALL * pages || [...wrong.values()].some((n) => n > ONE * pages)) process.exit(1);
