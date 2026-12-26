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

const FOLDER = `${import.meta.dir}/../rules`, PLACES = ["script", "anywhere"], FIELDS = ["status", "message", "all", "examples", "sources"];
/** What a report already uses for other things. */
const TAKEN = ["suspicious-program", "disguised", "program", "script", "shortcut", "disk-image", "encrypted", "too-large", "unsupported", "broken", "timeout", "no-model"];

export function checkRule(id: string, text: string): Rule {
  const fail = (what: string): never => { throw new Error(`The rule "${id}": ${what}`); };
  const list = (x: unknown): x is string[] => Array.isArray(x) && x.length > 0 && x.every((s) => typeof s === "string" && plain(s) !== "");
  const only = (x: object, known: string[]) => { for (const key of Object.keys(x)) if (!known.includes(key)) fail(`"${key}" is not known here. Possible are ${known.join(", ")}`); };
  if (!/^[a-z]+(?:-[a-z]+)*$/.test(id) || TAKEN.includes(id)) fail('the file must be called like "some-rule.yaml", with small letters and hyphens, and not like something that a report already uses');
  let r: any;
  try { r = YAML.parse(text); } catch (e) { fail(String(e)); }
  if (r === null || typeof r !== "object" || Array.isArray(r)) fail(`there must be the fields ${FIELDS.join(", ")}`);
  only(r, FIELDS);
  if (r.status !== "testing" && r.status !== "active") fail(`status must be "testing" or "active"`);
  if (![r.message?.en, r.message?.ja].every((s) => typeof s === "string" && s.trim())) fail("message needs the languages en and ja");
  if (!Array.isArray(r.all) || r.all.length < 2) fail("all needs at least two conditions, because one sign alone is found in ordinary pages, too");
  if (!["suspicious", "ordinary"].every((kind) => list(r.examples?.[kind]) && r.examples[kind].length >= 3)) fail("examples needs at least three pages under suspicious, and three under ordinary");
  if (!list(r.sources) || !r.sources.every((s: string) => s.startsWith("https://"))) fail("sources needs at least one https:// address of a public description");
  const all = r.all.map((c: unknown): Condition => {
    if (c === null || typeof c !== "object" || !Object.keys(c).length) return fail("each condition needs a place and a list of words");
    only(c, [...PLACES, "fact"]);
    return Object.fromEntries(Object.entries(c).map(([place, value]) => {
      const words = Array.isArray(value) ? value.flat() : value; // YAML can give a list a name and put it into others
      if (!list(words)) return fail(`${place} needs a list of words in quotation marks`);
      if (place === "fact") for (const w of words) if (!(FACTS as readonly string[]).includes(w)) fail(`the fact "${w}" is not known. Possible are ${FACTS.join(", ")}`);
      return [place, place === "fact" ? words : words.map(plain)];
    }));
  });
  return { id, status: r.status, message: { en: r.message.en, ja: r.message.ja }, all, examples: r.examples };
}

export const rules = (): Rule[] => readdirSync(FOLDER).filter((f) => f !== "README.md").sort().map((f) => checkRule(f.replace(/\.yaml$/, ""), readFileSync(`${FOLDER}/${f}`, "utf8")));

/** What the scan needs. */
export const published = () => rules().filter((r) => r.status === "active").map(({ id, all }) => ({ id, all }));
/** What a report needs. */
export const sentences = () => Object.fromEntries(rules().filter((r) => r.status === "active").map(({ id, message }) => [id, message]));
