/** Reads rules/. This runs while the library is built, so nothing of it is in the published files: import it `with { type: "macro" }`. */
import { readdirSync, readFileSync } from "node:fs";
import { YAML } from "bun";
import { type Condition, FACTS, plain } from "./page.ts";

export interface Rule {
  /** The name of its file. */
  id: string;
  /** Only active rules are published. */
  status: "testing" | "active";
  message: { en: string; ja: string };
  all: Condition[];
  /** Short pages on which the rule must fire, and others on which it must not. They begin with <svg if they are images. */
  examples: { suspicious: string[]; ordinary: string[] };
}

const FOLDER = `${import.meta.dir}/../rules`, PLACES = ["script", "link", "anywhere"], FIELDS = ["status", "message", "all", "examples", "sources"];
/** What a report already uses for other things. */
const TAKEN = ["program", "script", "shortcut", "disguised", "encrypted", "unsupported", "broken", "timeout"];

export function checkRule(id: string, text: string): Rule {
  const fail = (what: string): never => { throw new Error(`rules/${id}.yaml: ${what}`); };
  const list = (x: unknown): x is string[] => Array.isArray(x) && x.length > 0 && x.every((s) => typeof s === "string" && plain(s) !== "");
  const only = (x: object, known: string[]) => { for (const key of Object.keys(x)) if (!known.includes(key)) fail(`"${key}" is not known here. Possible are ${known.join(", ")}`); };
  if (!/^[a-z]+(?:-[a-z]+)*$/.test(id) || TAKEN.includes(id)) fail("the name must consist of small letters and hyphens, and must not be used for something else");
  let r: any;
  try { r = YAML.parse(text); } catch (e) { fail(String(e)); }
  if (r === null || typeof r !== "object" || Array.isArray(r)) fail(`there must be the fields ${FIELDS.join(", ")}`);
  only(r, FIELDS);
  if (r.status !== "testing" && r.status !== "active") fail(`status must be "testing" or "active"`);
  if (typeof r.message?.en !== "string" || typeof r.message.ja !== "string") fail("message needs the languages en and ja");
  if (!Array.isArray(r.all) || r.all.length < 2) fail("all needs at least two conditions, because one sign alone is found in ordinary pages, too");
  if (!["suspicious", "ordinary"].every((kind) => list(r.examples?.[kind]) && r.examples[kind].length >= 3)) fail("examples needs at least three pages under suspicious, and three under ordinary");
  if (!list(r.sources) || !r.sources.every((s: string) => s.startsWith("https://"))) fail("sources needs at least one https:// address of a public description");
  const all = r.all.map((c: unknown): Condition => {
    if (c === null || typeof c !== "object") return fail("each condition needs a place and a list of words");
    only(c, [...PLACES, "fact"]);
    return Object.fromEntries(Object.entries(c).map(([place, words]) => {
      if (!list(words)) return fail(`${place} needs a list of words in quotation marks`);
      if (place === "fact") for (const w of words) if (!(FACTS as readonly string[]).includes(w)) fail(`the fact "${w}" is not known. Possible are ${FACTS.join(", ")}`);
      return [place, place === "fact" ? words : words.map(plain)];
    }));
  });
  return { id, status: r.status, message: { en: r.message.en, ja: r.message.ja }, all, examples: r.examples };
}

export const rules = (): Rule[] => readdirSync(FOLDER).filter((f) => f.endsWith(".yaml")).sort().map((f) => checkRule(f.slice(0, -5), readFileSync(`${FOLDER}/${f}`, "utf8")));

/** What the scan needs. */
export const published = () => rules().filter((r) => r.status === "active").map(({ id, all }) => ({ id, all }));
/** What a report needs. */
export const sentences = () => Object.fromEntries(rules().filter((r) => r.status === "active").map(({ id, message }) => [id, message]));
