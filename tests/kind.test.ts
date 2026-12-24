import { expect, test } from "bun:test";
import { contentKind, nameKind } from "../src/kind.ts";

const file = (size: number, ...parts: [number, string | number[]][]) => {
  const b = new Uint8Array(size);
  for (const [at, x] of parts) b.set(typeof x === "string" ? new TextEncoder().encode(x) : x, at);
  return b;
};
const pe = file(1024, [0, "MZ"], [60, [0x80, 0, 0, 0]], [0x80, "PE\0\0"]);

test.each([
  ["a Windows program", pe, "windows-program"],
  ["an old DOS program", file(1024, [0, "MZ"], [2, [0, 0, 2, 0, 0, 0, 4, 0]]), "program"],
  ["a Linux program", file(64, [0, "\x7fELF"]), "program"],
  ["a Mac program", file(64, [0, [0xcf, 0xfa, 0xed, 0xfe]]), "program"],
  ["a Mac program for two processors", file(64, [0, [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]]), "program"],
  ["Android code", file(64, [0, "dex\n035\0"]), "program"],
  ["a Windows installer", file(4096, [0, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]], [30, [9, 0]], [48, [1, 0, 0, 0]], [1024 + 80, [0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]]), "program"],
  ["a Windows shortcut", file(76, [0, [0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]]), "shortcut"],
  ["a CD image", file(40000, [32769, "CD001"]), "disk-image"],
  ["a virtual disk", file(1024, [0, "vhdxfile"]), "disk-image"],
  ["a ZIP archive", file(64, [0, "PK\x03\x04"]), "zip"],
  ["an empty ZIP archive", file(22, [0, "PK\x05\x06"]), "zip"],
  ["a RAR archive", file(64, [0, "Rar!\x1a\x07"]), "archive"],
  ["a 7z archive", file(64, [0, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]]), "archive"],
  ["a tar archive", file(512, [257, "ustar"]), "archive"],
  ["a text that begins with MZ", file(300, [0, "MZ is how old programs begin, and this is only a text about them. ".repeat(4)]), "other"],
  ["Java code, which shares its first bytes with Mac programs", file(64, [0, [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x41]]), "other"],
  ["an old Word document", file(4096, [0, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]], [30, [9, 0]], [48, [1, 0, 0, 0]]), "other"],
  ["a PDF", file(64, [0, "%PDF-1.7"]), "other"],
  ["an empty file", file(0), "other"],
  ["two bytes", file(2, [0, "MZ"]), "other"],
] as const)("%s", (_, bytes, kind) => { expect(contentKind(bytes)).toBe(kind); });

test("a Windows program whose header lies beyond the part that was read", () => {
  const head = file(1024, [0, "MZ"], [60, [0, 0, 0x10, 0]]);
  expect(contentKind(head, 5_000_000)).toBe("windows-program");
  expect(contentKind(head, 1024)).toBe("other");
});

test.each([
  ["setup.exe", "program"], ["SETUP.EXE", "program"], ["setup.exe. ", "program"], ["app.msi", "program"], ["app.apk", "program"], ["app.jar", "program"], ["saver.scr", "program"],
  ["run.bat", "script"], ["invoice.js", "script"], ["page.hta", "script"], ["run.ps1", "script"], ["fix.reg", "script"], ["help.chm", "script"], ["open.command", "script"],
  ["report.lnk", "shortcut"], ["site.url", "shortcut"], ["find.search-ms", "shortcut"], ["app.desktop", "shortcut"],
  ["disk.iso", "disk-image"], ["disk.dmg", "disk-image"],
  ["old.tgz", "archive"], ["data.gz", "archive"],
  ["report.pdf", "other"], ["www.example.com", "other"], ["script.py", "other"], ["README", "other"], [".js", "script"], [".bashrc", "other"], ["folder/setup.exe.", "program"], ["setup.js/.", "script"], ["", "other"],
] as const)("the name %j means %s", (name, kind) => { expect(nameKind(name)).toBe(kind); });
