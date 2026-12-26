import { describe, expect, test } from "bun:test";
import { matches, readPage } from "../src/page.ts";
import { checkRule, published, rules, sentences } from "../src/rules.ts";

const good = `
status: testing
message: { en: does something, ja: 何かをします }
all:
  - script: [Navigator.Clipboard]
  - anywhere: ["Win + R"]
    fact: [little-text]
examples: { suspicious: [a, b, c], ordinary: [d, e, f] }
sources: ["https://example.com/"]
`;

test("a rule can be written the way people write", () => {
  expect(checkRule("some-rule", good)).toEqual({ id: "some-rule", status: "testing", message: { en: "does something", ja: "何かをします" }, all: [{ script: ["navigator.clipboard"] }, { anywhere: ["win+r"], fact: ["little-text"] }], examples: { suspicious: ["a", "b", "c"], ordinary: ["d", "e", "f"] } });
});

test("a list with a name can stand in others", () => {
  expect(checkRule("some-rule", good.replace("[Navigator.Clipboard]", "[&words [a, B], c]").replace('["Win + R"]', "[*words]")).all).toEqual([{ script: ["a", "b", "c"] }, { anywhere: ["a", "b"], fact: ["little-text"] }]);
});

describe("mistakes are refused, with the name of the rule", () => {
  const mistakes: [string, string, RegExp][] = [
    ["a misspelled place", good.replace("script:", "scripts:"), /scripts/],
    ["a misspelled field", good.replace("status:", "state:"), /status/],
    ["an unknown field", `${good}\nseverity: high`, /severity/],
    ["an unknown fact", good.replace("little-text", "litle-text"), /litle-text/],
    ["another status", good.replace("testing", "on"), /status/],
    ["only one condition", good.replace(/  - script.*\n/, ""), /two conditions/],
    ["a condition without words", good.replace("script: [Navigator.Clipboard]", "script: []"), /script/],
    ["a condition without a place", good.replace("script: [Navigator.Clipboard]", "{}"), /place/],
    ["a word without letters", good.replace("Win + R", "  "), /anywhere/],
    ["a word that is not text", good.replace('"Win + R"', "404"), /anywhere/],
    ["a word instead of a list", good.replace('["Win + R"]', '"Win + R"'), /anywhere/],
    ["a missing language", good.replace(", ja: 何かをします", ""), /message/],
    ["an empty sentence", good.replace("何かをします", '""'), /message/],
    ["too few examples", good.replace("[d, e, f]", "[d, e]"), /examples/],
    ["no source", good.replace('["https://example.com/"]', "[]"), /source/],
    ["a source that is not a link", good.replace("https://example.com/", "a friend"), /source/],
    ["no conditions", good.replace(/all:[^]*?(?=examples)/, ""), /conditions/],
    ["something else", "- hello", /some-rule/],
    ["broken YAML", "a: [", /some-rule/],
  ];
  test("another ending", () => expect(() => checkRule("some-rule.yml", good)).toThrow(/some-rule.yaml/));
  for (const [name, text, message] of mistakes) test(name, () => {
    expect(() => checkRule("some-rule", text)).toThrow(message);
    expect(() => checkRule("some-rule", text)).toThrow(/some-rule/);
  });
  test("a name with other letters", () => expect(() => checkRule("Some rule", good)).toThrow(/some-rule.yaml/));
  test("a name that means something else already", () => { for (const name of ["encrypted", "too-large"]) expect(() => checkRule(name, good)).toThrow(/already/); });
});

describe("the examples of the rules", () => {
  for (const { id, all, examples } of rules()) for (const [kind, pages] of Object.entries(examples)) for (const page of pages) test(`${id}, ${kind}: ${page.slice(0, 60)}`, () => {
    expect(matches(all, readPage(page, page.startsWith("<svg")))).toBe(kind === "suspicious");
    expect(page.replace(/https?:\/\/(?:example\.(?:com|org|net)|www\.w3\.org)\//g, "")).not.toMatch(/https?:/); // no real addresses
  });
});

test("ordinary pages that are too long for an example", () => {
  const data = Buffer.from(Uint8Array.from({ length: 3000 }, (_, i) => i * 7919 >> 3)).toString("base64"), save = `a.href = URL.createObjectURL(new Blob([csv])); a.download = "table.csv"`;
  for (const page of [
    `<script>plot("chart", [{ y: { dtype: "f8", bdata: "${data}" } }]); ${save}</script>`, `<script>const rows = [${"[1, 2, 250],".repeat(900)}]; ${save}</script>`,
    `<h1>How to install it</h1>${"<p>A few words about this step.</p>".repeat(30)}<button onclick="navigator.clipboard.writeText(line)">Copy</button> Open a terminal and paste the line`,
    `<link rel="stylesheet" href="data:text/css;base64,${data}"><a download href="/report.pdf">Report</a>`, `<input type="hidden" name="state" value="${data}"><a download href="/report.pdf">Report</a>`,
  ]) expect(rules().filter(({ all }) => matches(all, readPage(page))).map(({ id }) => id)).toEqual([]);
});

test("hidden-redirect is about pages with hardly anything else in them", () => {
  const { all } = rules().find((r) => r.id === "hidden-redirect")!, trick = `<script>location.href = atob("aHR0cHM6Ly9leGFtcGxlLmNvbS8=")</script>`, fires = (page: string) => matches(all, readPage(page));
  expect([fires(trick), fires(`${trick}<p>${"word ".repeat(160)}</p>`), fires(`${trick}<script>${"a();".repeat(8_000)}</script>`)]).toEqual([true, false, false]);
});

test("all rules can be read, and only active ones are published", () => {
  const active = rules().filter((r) => r.status === "active").map((r) => r.id);
  expect(published().map((r) => r.id)).toEqual(active);
  expect(Object.keys(sentences())).toEqual(active);
});
