import { contentKind, extension, HEAD_BYTES, nameKind } from "./kind.ts";
import { type Model, score } from "./model.ts";
import { isDisguised, RUNS } from "./name.ts";
import { type Condition, decodePage, matches, type Page, PAGES, readPage } from "./page.ts";
import { features } from "./pe.ts";
import { published } from "./rules.ts" with { type: "macro" };
import { type Budget, openZip, Unreadable } from "./zip.ts";

export interface Report {
  /** The strongest thing that was found. "nothing-found" does not mean safe: see README. */
  verdict: "threat" | "caution" | "unchecked" | "nothing-found";
  findings: Finding[];
  /** What could not be looked at, whatever the verdict. */
  unchecked: Unchecked[];
  /** Only if a program was judged: the day until which the model knows malware, such as "2026-12-31". */
  knowsUntil?: string;
}

/** One line for each kind of finding, however many files it concerns. */
export interface Finding {
  /**
   * suspicious-program: a Windows program that resembles known malware. disguised: the name hides what a double click does.
   * program, script, shortcut, disk-image: opening it runs something.
   * All others are the names of rules (see rules/) for what web pages and SVG images do. There can be new ones in every version.
   */
  code: "suspicious-program" | "disguised" | "program" | "script" | "shortcut" | "disk-image" | (string & {});
  level: "threat" | "caution";
  /** The first file it concerns: the name of the scanned file, then the way through the archives. */
  path: string[];
  count: number;
}

export interface Unchecked {
  reason: "encrypted" | "too-large" | "unsupported" | "broken" | "timeout" | "no-model";
  path: string[];
  count: number;
}

export interface ScanOptions {
  /** What the file is called. The name decides what a double click does. */
  name: string;
  /** Called only when there is a Windows program to judge. The signal says when the time is up. */
  model: (signal: AbortSignal) => Promise<Model>;
  /** Milliseconds after which the scan ends with what it has. */
  timeout?: number;
  /** Called with what is known so far, each time something new is found. */
  onProgress?: (report: Report) => void;
}

const MB = 1 << 20;
/** The false alarms were measured on programs up to this size. */
const MAX_PROGRAM = 30 * MB;
const MAX_PAGE = 10 * MB;
const MAX_DEPTH = 5, MAX_ENTRIES = 10_000, MAX_NESTED = 64 * MB, MAX_UNPACKED = 512 * MB;

const RULES: { id: string; all: Condition[] }[] = published();

/** A file on its own, or one inside an archive: see Entry in zip.ts. */
interface Item {
  names: string[];
  size: number;
  broken: boolean;
  read: (max: number) => Promise<Uint8Array>;
  /** Only for a file on its own, which does not have to fit in memory. */
  blob?: Blob;
}

class TimeIsUp extends Error {
  constructor(readonly path: string[]) { super("timeout"); }
}

/** Looks at a file without running it, writing it anywhere or sending it anywhere. */
export async function scan(file: Blob, { name, model, timeout = 30_000, onProgress }: ScanOptions): Promise<Report> {
  const findings = new Map<string, Finding>(), unchecked = new Map<string, Unchecked>(), deadline = performance.now() + timeout;
  const budget: Budget = { entries: MAX_ENTRIES, bytes: MAX_UNPACKED };
  /** Bytes of the inner archives that are open, which are in memory. */
  let held = 0;
  let knowsUntil: string | undefined;

  const report = (): Report => {
    const found = [...findings.values()].sort((a, b) => Number(b.level === "threat") - Number(a.level === "threat"));
    return { verdict: found[0]?.level ?? (unchecked.size ? "unchecked" : "nothing-found"), findings: found, unchecked: [...unchecked.values()], ...(knowsUntil !== undefined && { knowsUntil }) };
  };
  const find = (code: Finding["code"], path: string[]) => {
    const known = findings.get(code);
    if (known) { known.count++; return; }
    findings.set(code, { code, level: code === "suspicious-program" || code === "disguised" ? "threat" : "caution", path, count: 1 });
    onProgress?.(report());
  };
  const skip = (reason: Unchecked["reason"], path: string[]) => {
    const known = unchecked.get(reason);
    if (known) { known.count++; return; }
    unchecked.set(reason, { reason, path, count: 1 });
    onProgress?.(report());
  };
  /** Runs `work`. If the file cannot be read, notes why and returns null. */
  const attempt = async <T>(item: Item, path: string[], work: () => Promise<T>): Promise<T | null> => {
    try { return await work(); } catch (e) {
      if (!(e instanceof Unreadable)) throw e;
      skip(e.reason, path);
      return null;
    }
  };

  /** Everything in it, or null if that is more than `max` or cannot be read. The size that an archive states says little: tools do not mind if it is wrong. */
  const readAll = (item: Item, path: string[], max: number) => attempt(item, path, async () => {
    const b = await item.read(max + 1);
    if (b.length > max) throw new Unreadable("too-large");
    return b;
  });

  async function look(item: Item, path: string[]): Promise<void> {
    if (performance.now() > deadline) throw new TimeIsUp(path);
    const head = await attempt(item, path, () => item.read(HEAD_BYTES + 1)), whole = head !== null && head.length <= HEAD_BYTES;
    if (!head?.length && item.names.every((n) => /[/\\]\.?$/.test(n))) { // a folder
      if (item.broken) skip("broken", path);
      return;
    }
    // Beyond the head, the size that an archive states is not to be trusted. When nothing can be read, the names still tell something.
    const content = head ? contentKind(head, whole ? head.length : Math.max(item.size, MAX_PROGRAM)) : "other";

    const disguise = item.names.find((n) => isDisguised(n, content));
    if (disguise !== undefined) {
      path = [...path.slice(0, -1), disguise];
      find("disguised", path);
    }
    const suspicious = content === "windows-program" && await isSuspicious(item, path);
    if (suspicious) find("suspicious-program", path);
    const named = item.names.map(nameKind), kind = [content, ...named].find((k) => RUNS.has(k));
    if (kind && disguise === undefined && !suspicious) find(kind === "windows-program" ? "program" : kind as Finding["code"], path);

    const xml = item.names.map((n) => PAGES.get(extension(n))).find((x) => x !== undefined);
    if (head?.length && xml !== undefined) {
      const b = await readAll(item, path, MAX_PAGE);
      let page: Page | null = null, met: typeof RULES = [];
      try {
        page = b && readPage(decodePage(b), xml);
        met = RULES.filter(({ all }) => page && matches(all, page));
      } catch { item.broken = true; } // a page that exceeds what the browser can hold must not end the scan
      for (const { id } of met) find(id, path);
      if (page && !page.whole) skip("too-large", path);
    }

    // Tools find an archive by its end, whatever stands in front.
    if (content === "zip" || head?.length && content !== "archive" && item.names.some((n) => extension(n) === "zip")) await lookInside(item, path);
    else if (content === "archive" || head && content === "other" && named.includes("archive")) skip("unsupported", path);
    if (item.broken) skip("broken", path);
  }

  async function isSuspicious(item: Item, path: string[]): Promise<boolean> {
    const program = await readAll(item, path, MAX_PROGRAM);
    if (!program) return false;
    const vector = features(program);
    if (!vector) { item.broken = true; return false; }
    const loaded = await model(AbortSignal.timeout(Math.max(0, Math.ceil(deadline - performance.now())))).catch(() => null);
    if (!loaded) { skip("no-model", path); return false; }
    knowsUntil = loaded.knowsUntil;
    return score(loaded, vector) > loaded.line;
  }

  async function lookInside(item: Item, path: string[]): Promise<void> {
    if (path.length > MAX_DEPTH) return skip("too-large", path);
    const inner = item.blob ? null : await readAll(item, path, MAX_NESTED - held), blob = item.blob ?? (inner && new Blob([inner as Uint8Array<ArrayBuffer>]));
    const archive = blob && await attempt(item, path, () => openZip(blob, budget));
    if (!archive) return;
    held += inner?.length ?? 0;
    for (const entry of archive.entries) await look(entry, [...path, entry.names[0]!]);
    held -= inner?.length ?? 0;
    // Reading the entries can bring these out.
    if (archive.more) skip("too-large", path);
    if (archive.broken) item.broken = true;
  }

  try {
    await look({ names: [name], size: file.size, broken: false, read: async (max) => new Uint8Array(await file.slice(0, max).arrayBuffer()), blob: file }, [name]);
  } catch (e) {
    if (!(e instanceof TimeIsUp)) throw e;
    skip("timeout", e.path);
  }
  return report();
}
