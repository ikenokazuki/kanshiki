/** What a file is, from its first bytes and from its name. Neither is trusted alone: the name decides what a double click does, the bytes what is really there. */
export type Kind = "windows-program" | "program" | "script" | "shortcut" | "disk-image" | "zip" | "archive" | "other";

/** How many bytes from the start contentKind() needs. A CD image shows itself only after 32 KB. */
export const HEAD_BYTES = 40_000;

const NAMES: [Kind, string][] = [
  ["program", "exe scr pif cpl dll sys ocx xll msi msp msu msix msixbundle appx appxbundle appinstaller application diagcab jar jnlp apk xapk deb rpm pkg mpkg appimage"],
  ["script", "js jse vbs vbe wsf wsh wsc sct hta bat cmd ps1 reg msc chm command tool terminal"],
  ["shortcut", "lnk url scf desktop library-ms search-ms searchconnector-ms settingcontent-ms appref-ms website"],
  ["disk-image", "iso img vhd vhdx dmg"],
  ["archive", "rar 7z gz tgz bz2 tbz2 xz txz zst tar cab lzh lha arj ace"],
];
const BY_NAME = new Map(NAMES.flatMap(([kind, list]) => list.split(" ").map((e) => [e, kind] as const)));

/** The last part of a path. Windows ignores dots and blanks at the end of a name, and other tools a separator, so they are left out. */
export function baseName(path: string): string {
  let end = path.length;
  while (end && ". /\\".includes(path[end - 1]!)) end--;
  const name = path.slice(0, end);
  return name.slice(Math.max(name.lastIndexOf("/"), name.lastIndexOf("\\")) + 1);
}

export function extension(name: string): string {
  const base = baseName(name), dot = base.lastIndexOf(".");
  return dot >= 0 ? base.slice(dot + 1).toLowerCase() : "";
}

export function nameKind(name: string): Kind {
  return BY_NAME.get(extension(name)) ?? "other";
}

const MAGIC: [Kind, number, string][] = [
  ["program", 0, "\x7fELF"], ["program", 0, "dex\n"],
  ["program", 0, "\xfe\xed\xfa\xce"], ["program", 0, "\xfe\xed\xfa\xcf"], ["program", 0, "\xce\xfa\xed\xfe"], ["program", 0, "\xcf\xfa\xed\xfe"],
  ["shortcut", 0, "L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F"],
  ["disk-image", 0, "vhdxfile"], ["disk-image", 0, "conectix"], ["disk-image", 32769, "CD001"], ["disk-image", 32769, "BEA01"],
  ["zip", 0, "PK\x03\x04"], ["zip", 0, "PK\x05\x06"], ["zip", 0, "PK\x07\x08"],
  ["archive", 0, "Rar!\x1a\x07"], ["archive", 0, "7z\xbc\xaf\x27\x1c"], ["archive", 0, "MSCF"], ["archive", 257, "ustar"],
];

/** Judges by the bytes alone. `head` is the start of the file, up to HEAD_BYTES; `size` is the size of the whole file. */
export function contentKind(head: Uint8Array, size = head.length): Kind {
  const view = new DataView(head.buffer, head.byteOffset, head.length);
  const u16 = (at: number) => at + 2 <= head.length ? view.getUint16(at, true) : 0;
  const u32 = (at: number) => at + 4 <= head.length ? view.getUint32(at, true) : 0;
  const has = (at: number, text: string) => at + text.length <= head.length && [...text].every((c, i) => head[at + i] === c.charCodeAt(0));

  if (has(0, "MZ") && size >= 64) {
    const header = u32(60);
    if (has(header, "PE\0\0") || header + 4 > head.length && header < size) return "windows-program";
    // A DOS program states its own size and that of its header. A text that begins with MZ gives impossible numbers.
    const pages = u16(4);
    return u16(2) < 512 && pages > 0 && (pages - 1) * 512 <= size && u16(8) * 16 <= size ? "program" : "other";
  }
  // Mac programs for several processors share these bytes with Java code, which has its version (45 or more) where Macs keep a small count.
  if (has(0, "\xca\xfe\xba\xbe")) return head.length >= 8 && view.getUint32(4) < 45 ? "program" : "other";
  // An Office document and a Windows installer are the same container. The class id of the first directory entry tells them apart.
  if (has(0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) {
    const id = (u32(48) + 1) * 2 ** u16(30) + 80;
    return (has(id, "\x84\x10\x0c") || has(id, "\x86\x10\x0c")) && has(id + 3, "\0\0\0\0\0\xc0\0\0\0\0\0\0F") ? "program" : "other";
  }
  return MAGIC.find(([, at, text]) => has(at, text))?.[0] ?? "other";
}
