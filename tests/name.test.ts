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
  ["a program named as a document", "invoice.pdf", "windows-program"],
  ["a Linux program named as a picture", "photo.png", "program"],
  ["a shortcut named as a text", "readme.txt", "shortcut"],
] as const)("%s", (_, name, content) => { expect(isDisguised(name, content)).toBe(true); });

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
  ["an Arabic name with ordinary direction marks", "\u200Fتقرير\u200F.exe", "windows-program"],
  ["a program among the data files of another", "resources.dat", "windows-program"],
] as const)("not a disguise: %s", (_, name, content) => { expect(isDisguised(name, content)).toBe(false); });
