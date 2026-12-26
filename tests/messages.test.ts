import { expect, test } from "bun:test";
import { describe as say } from "../src/messages.ts";
import type { Report } from "../src/scan.ts";

const REPORT: Report = {
  verdict: "threat",
  findings: [{ code: "disguised", level: "threat", path: ["a.zip", "請求書\u202Efdp.exe"], count: 1 }, { code: "program", level: "caution", path: ["a.zip", "b.dll"], count: 3 }],
  unchecked: [{ reason: "encrypted", path: ["a.zip", "c.txt"], count: 2 }],
};

test("says where and how many, with tricks in names made visible", () => {
  expect(say(REPORT, "en")).toEqual({
    title: "This may be malware. Do not open it.",
    lines: [
      "“a.zip › 請求書\uFFFDfdp.exe” hides behind its name that it can run",
      "“a.zip › b.dll” is a program (and 2 more)",
      "“a.zip › c.txt” is protected by a password, so its contents were not checked (and 1 more)",
    ],
  });
  expect(say(REPORT, "ja").lines[1]).toBe("「a.zip › b.dll」ほか 2 件: プログラムです");
});

test("shortens long names, but not their ending", () => {
  const [line] = say({ ...REPORT, findings: [], unchecked: [{ reason: "broken", path: [`${"long ".repeat(9000)}.pdf.exe`], count: 1 }] }, "en").lines;
  expect(line!.length).toBeLessThan(150);
  expect(line).toContain(".pdf.exe”");
});

test("says what a page does, and not that a program would run", () => {
  const page: Report = { verdict: "caution", findings: [{ code: "asks-to-run-command", level: "caution", path: ["a.html"], count: 1 }], unchecked: [] };
  expect(say(page, "en")).toEqual({ title: "This page behaves like pages that trick people. Open it only if you expected it and know who sent it, and do not do what it tells you.", lines: ["“a.html” copies a command and tells you to run it on your computer"] });
  expect(say({ ...page, findings: [...page.findings, REPORT.findings[1]!] }, "en").title).toStartWith("Opening this can run a program.");
  expect(say({ ...page, findings: [{ ...page.findings[0]!, code: "from-a-newer-version" }] }, "ja").lines).toEqual(["「a.html」: from-a-newer-version"]);
});

test("does not call anything safe", () => {
  const nothing: Report = { verdict: "nothing-found", findings: [], unchecked: [] };
  expect(say(nothing, "en")).toEqual({ title: "Nothing unusual about its name and type. Whether its contents are safe is not known.", lines: [] });
  expect(say(nothing, "ja").title).toContain("分かりません");
});

test("says when the model is too old to know recent malware", () => {
  const lines = (knowsUntil: string, today: string, language: "en" | "ja" = "en") => say({ ...REPORT, findings: [], unchecked: [], knowsUntil }, language, Date.parse(today)).lines;
  expect(lines("2026-10-01", "2026-12-30")).toEqual([]); // 90 days
  expect(lines("2026-10-01", "2026-12-31")).toEqual(["Programs were judged with data from 2026-10-01. Newer malware may go unnoticed."]);
  expect(lines("2026-10-01", "2026-12-31", "ja")).toEqual(["プログラムの判定に使ったデータが古くなっています（2026-10-01 まで）。新しいウイルスには気付けないことがあります。"]);
  expect(lines("not a day", "2026-12-31")).toHaveLength(1);
  expect(say({ ...REPORT, knowsUntil: "2020-01-01" }, "en").lines).toHaveLength(4);
});
