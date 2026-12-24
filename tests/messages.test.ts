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

test("does not call anything safe", () => {
  const nothing: Report = { verdict: "nothing-found", findings: [], unchecked: [] };
  expect(say(nothing, "en")).toEqual({ title: "Nothing unusual about its name and type. Whether its contents are safe was not checked.", lines: [] });
  expect(say(nothing, "ja").title).toContain("確かめていません");
});
