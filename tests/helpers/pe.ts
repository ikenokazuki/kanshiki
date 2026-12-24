/** Builds small Windows programs that are correct in structure and harmless: their only code is an instruction that returns at once. */
export interface Section { name: string; data: Uint8Array; flags?: number }
export interface Shape {
  wide?: boolean;
  dll?: boolean;
  /** Library name -> functions, by name or by number. */
  imports?: Record<string, (string | number)[]>;
  sections?: Section[];
  /** Data behind the last section, where installers keep their contents. */
  overlay?: Uint8Array;
  timestamp?: number;
}

export const CODE = 0x60000020, READ_ONLY = 0x40000040, WRITABLE = 0xc0000040;
export const ascii = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** Bytes that look compressed. The same seed gives the same bytes. */
export function noise(length: number, seed = 1): Uint8Array {
  return Uint8Array.from({ length }, () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return seed & 255; });
}

const FILE_UNIT = 0x200, MEMORY_UNIT = 0x1000;
const up = (x: number, unit: number) => Math.ceil(x / unit) * unit;

function importSection(address: number, libraries: [string, (string | number)[]][], wide: boolean): Uint8Array {
  const step = wide ? 8 : 4, thunks = libraries.reduce((n, [, f]) => n + (f.length + 1) * step, 0), names = (libraries.length + 1) * 20 + 2 * thunks;
  const texts: Uint8Array[] = [];
  let end = names;
  const add = (b: Uint8Array) => { const at = end; texts.push(b); end += b.length; return address + at; };
  const head = new Uint8Array(names), view = new DataView(head.buffer);
  let lookup = (libraries.length + 1) * 20;
  libraries.forEach(([library, functions], i) => {
    view.setUint32(20 * i, address + lookup, true);
    view.setUint32(20 * i + 12, add(ascii(`${library}\0`)), true);
    view.setUint32(20 * i + 16, address + lookup + thunks, true);
    for (const f of functions) {
      const low = typeof f === "number" ? f : add(ascii(`\0\0${f}\0`)), high = typeof f === "number" ? 0x80000000 : 0;
      for (const at of [lookup, lookup + thunks]) {
        view.setUint32(at, wide ? low : (low | high) >>> 0, true);
        if (wide) view.setUint32(at + 4, high, true);
      }
      lookup += step;
    }
    lookup += step;
  });
  return concat(head, ...texts);
}

export function buildPe({ wide = false, dll = false, imports = {}, sections = [], overlay = new Uint8Array(), timestamp = 0x60000000 }: Shape = {}): Uint8Array<ArrayBuffer> {
  const libraries = Object.entries(imports), optionalSize = wide ? 240 : 224, table = 64 + 24 + optionalSize;
  const all: Required<Section>[] = [{ name: ".text", data: Uint8Array.of(0xc3), flags: CODE }, ...sections].map((s) => ({ flags: READ_ONLY, ...s }));
  const headers = up(table + 40 * (all.length + (libraries.length ? 1 : 0)), FILE_UNIT);
  const addressOf = (i: number) => all.slice(0, i).reduce((a, s) => a + up(s.data.length || 1, MEMORY_UNIT), MEMORY_UNIT);
  const importAddress = addressOf(all.length);
  if (libraries.length) all.push({ name: ".idata", data: importSection(importAddress, libraries, wide), flags: WRITABLE });

  const head = new Uint8Array(headers), view = new DataView(head.buffer);
  const u16 = (at: number, x: number) => view.setUint16(at, x, true), u32 = (at: number, x: number) => view.setUint32(at, x, true);
  head.set(ascii("MZ")); u32(60, 64); head.set(ascii("PE\0\0"), 64);
  u16(68, wide ? 0x8664 : 0x14c); u16(70, all.length); u32(72, timestamp); u16(84, optionalSize); u16(86, (wide ? 0x22 : 0x102) | (dll ? 0x2000 : 0));
  const o = 88;
  u16(o, wide ? 0x20b : 0x10b); head[o + 2] = 14;
  u32(o + 4, FILE_UNIT); u32(o + 16, MEMORY_UNIT); u32(o + 20, MEMORY_UNIT);
  if (wide) u32(o + 24, 0x400000); else u32(o + 28, 0x400000);
  u32(o + 32, MEMORY_UNIT); u32(o + 36, FILE_UNIT); u16(o + 40, 6); u16(o + 48, 6); u32(o + 56, addressOf(all.length)); u32(o + 60, headers); u16(o + 68, 2); u16(o + 70, 0x8160);
  const step = wide ? 8 : 4;
  [0x100000, 0x1000, 0x100000, 0x1000].forEach((x, i) => u32(o + 72 + i * step, x));
  const directories = o + 76 + 4 * step;
  u32(directories, 16);
  if (libraries.length) { u32(directories + 12, importAddress); u32(directories + 16, (libraries.length + 1) * 20); }

  let fileAt = headers;
  all.forEach((s, i) => {
    const at = table + 40 * i, size = up(s.data.length, FILE_UNIT);
    head.set(ascii(s.name).subarray(0, 8), at);
    u32(at + 8, s.data.length); u32(at + 12, addressOf(i)); u32(at + 16, size); u32(at + 20, size ? fileAt : 0); u32(at + 36, s.flags);
    fileAt += size;
  });
  return concat(head, ...all.map((s) => concat(s.data, new Uint8Array(up(s.data.length, FILE_UNIT) - s.data.length))), overlay);
}

/** Asks for nothing special. The model puts it below the line. */
export const ORDINARY: Shape = { imports: { "KERNEL32.dll": ["CreateFileW", "ReadFile", "CloseHandle"] } };

/** Names the functions that programs use to take over other programs, and carries a block of noise. Nothing in it can run, but the model puts it far above the line. */
export const SUSPICIOUS: Shape = {
  imports: {
    "KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess", "GetProcAddress", "LoadLibraryA"],
    "ADVAPI32.dll": ["RegSetValueExA"], "USER32.dll": ["GetAsyncKeyState"], "WS2_32.dll": [115, 23, 4], "WININET.dll": ["InternetOpenA", "InternetReadFile"],
  },
  sections: [{ name: ".data", data: noise(50_000), flags: WRITABLE }],
  timestamp: 0x66000000,
};

/** One of everything the string search knows. */
export const WORDY: Shape = {
  wide: true, dll: true, imports: { "OLEAUT32.dll": [2, 6, 999], "KERNEL32.dll": ["Sleep"] },
  sections: [{
    name: ".rdata",
    data: ascii([
      "see http://example.com/a and https://example.org", "http://", "xhttp://no", "button.click()", "click first", "C:/Windows/x", "HKCU and KHLM", "address 192.0.2.17 ok", "2001:0db8:0000:0000:0000:0000:0000:0001",
      "00:1A:2b:3C:4d:5E", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "PowerShell -enc cmd.exe /c", "This program cannot be run in DOS mode.", "four", "<script>eval(x)</script>",
    ].join("\0") + "\0"),
  }, { name: "caf\xe9", data: noise(700, 7) }],
  overlay: concat(ascii("PK\x03\x04"), noise(900, 3)),
};

/** Two sections at the same place in memory. Which of them is meant depends on what was looked up before. */
function overlapping(): Uint8Array<ArrayBuffer> {
  const b = buildPe({ sections: [{ name: ".a", data: noise(16) }, { name: ".b", data: noise(2048, 2) }], overlay: noise(3000, 3) }), view = new DataView(b.buffer);
  const table = 64 + 24 + 224, directories = 88 + 96, address = view.getUint32(table + 40 + 12, true);
  view.setUint32(table + 80 + 12, address, true);
  [[address + 0x600, 0], [address + 0x10, 3000]].forEach(([at, size], i) => { view.setUint32(directories + 8 * (i + 2), at!, true); view.setUint32(directories + 8 * (i + 2) + 4, size!, true); });
  return b;
}

/** Programs whose numbers are known from the code that the accuracy was measured with: fixtures/features.json. */
export const EXAMPLES = { ORDINARY: buildPe(ORDINARY), SUSPICIOUS: buildPe(SUSPICIOUS), WORDY: buildPe(WORDY), OVERLAPPING: overlapping() };
