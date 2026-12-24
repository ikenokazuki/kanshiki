import { expect, test } from "bun:test";
import { isDisguised } from "../src/name.ts";

test.each([
  ["a program that calls itself a PDF", "invoice.pdf.exe", "windows-program"],
  ["a script behind a picture's name", "photo.JPG.js", "other"],
  ["a shortcut behind a document's name", "請求書.docx.lnk", "shortcut"],
  ["a disk image behind a document's name", "report.pdf.iso", "disk-image"],
  ["blanks that push the real ending out of sight", "report.pdf                    .exe", "windows-program"],
  ["blanks without a second ending", "report            .exe", "windows-program"],
  ["wide blanks", "請求書\u3000\u3000\u3000\u3000\u3000\u3000\u3000.scr", "windows-program"],
  ["a character that turns the text around", "annual\u202Efdp.exe", "windows-program"],
  ["Windows ignores dots and blanks at the end", "invoice.pdf.exe. .", "windows-program"],
  ["blanks and then something short", `invoice.pdf${" ".repeat(60)}x.exe`, "windows-program"],
  ["a wide dot and wide letters", "invoice．ｐｄｆ.exe", "windows-program"],
  ["marks that turn the ending to the front", "\u2067invoice.pdf\u200F.exe", "windows-program"],
  ["two dots", "invoice.pdf..js", "other"],
  ["a folder that is none", "invoice.pdf.js/.", "other"],
  ["a program named as a document", "invoice.pdf", "windows-program"],
  ["a Linux program named as a picture", "photo.png", "program"],
  ["a shortcut named as a text", "readme.txt", "shortcut"],
] as const)("%s", (_, name, content) => { expect(isDisguised(name, content)).toBe(true); });

test("a character that cannot be seen does not hide a document's ending", () => {
  for (const c of [0xa0, 0xad, 0x115f, 0x2003, 0x200b, 0x200d, 0x2060, 0x2800, 0x3000, 0x3164, 0xfe0f, 0xfeff, 0x1f, 0xe0020]) {
    for (const [name, content] of [[`invoice.pdf${String.fromCodePoint(c)}.exe`, "windows-program"], [`invoice.p${String.fromCodePoint(c)}df.js`, "other"]] as const) {
      expect([c.toString(16), isDisguised(name, content)]).toEqual([c.toString(16), true]);
    }
  }
});

test.each([
  ["an ordinary program", "setup.exe", "windows-program"],
  ["a version number", "Setup-1.2.3.exe", "windows-program"],
  ["a self-extracting archive, which is named like this", "git-sdk-installer-1.0.8-32.7z.exe", "windows-program"],
  ["a tool for text files", "Concatenate.csv.exe", "windows-program"],
  ["pdf.js, which is really called that", "pdf.js", "other"],
  ["a minified script", "app.min.js", "other"],
  ["two endings that are both harmless", "scan.jpg.pdf", "other"],
  ["a program without an ending", "setup", "windows-program"],
  ["a library under an unusual name", "module.node", "windows-program"],
  ["one blank", "My program .exe", "windows-program"],
  ["a turning character in a harmless name", "a\u202Eb.pdf", "other"],
  ["a flag, which is made of seven characters", "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}.exe", "windows-program"],
  ["an Arabic name with ordinary direction marks", "\u200Fتقرير\u200F.exe", "windows-program"],
  ["a program among the data files of another", "resources.dat", "windows-program"],
] as const)("not a disguise: %s", (_, name, content) => { expect(isDisguised(name, content)).toBe(false); });
