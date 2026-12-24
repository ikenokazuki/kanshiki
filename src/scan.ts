import { contentKind, extension, HEAD_BYTES, nameKind } from "./kind.ts";
import { type Model, score, THRESHOLD } from "./model.ts";
import { isDisguised, RUNS } from "./name.ts";
import { features } from "./pe.ts";
import { openZip, Unreadable } from "./zip.ts";

export interface Report {
  /** The strongest thing that was found. "nothing-found" does not mean safe: see README. */
  verdict: "threat" | "caution" | "unchecked" | "nothing-found";
  findings: Finding[];
  /** What could not be looked at, whatever the verdict. */
  unchecked: Unchecked[];
}

/** One line for each kind of finding, however many files it concerns. */
export interface Finding {
  /**
   * suspicious-program: a Windows program that resembles known malware. disguised: the name hides what a double click does.
   * The others say what kind of file it is: opening it runs something.
   */
  code: "suspicious-program" | "disguised" | "program" | "script" | "shortcut" | "disk-image";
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
}

const MB = 1 << 20;
/** The false alarms were measured on programs up to this size. */
const MAX_PROGRAM = 30 * MB;
const MAX_DEPTH = 5, MAX_ENTRIES = 10_000, MAX_NESTED = 64 * MB, MAX_UNPACKED = 512 * MB;

/** A file on its own, or one inside an archive. */
interface Item {
  size: number;
  /** The first `max` bytes. */
  read: (max: number) => Promise<Uint8Array>;
  /** Only for a file on its own, which does not have to fit in memory. */
  blob?: Blob;
}

/** Ends the scan with what it has. */
class Stop extends Error {
  constructor(readonly reason: "timeout" | "too-large", readonly path: string[]) { super(reason); }
}

/** Looks at a file without running it, writing it anywhere or sending it anywhere. */
export async function scan(file: Blob, { name, model, timeout = 30_000 }: ScanOptions): Promise<Report> {
  const findings = new Map<string, Finding>(), unchecked = new Map<string, Unchecked>(), deadline = performance.now() + timeout;
  let entriesLeft = MAX_ENTRIES, bytesLeft = MAX_UNPACKED;

  const find = (code: Finding["code"], path: string[]) => {
    const known = findings.get(code);
    if (known) known.count++; else findings.set(code, { code, level: code === "suspicious-program" || code === "disguised" ? "threat" : "caution", path, count: 1 });
  };
  const skip = (reason: Unchecked["reason"], path: string[]) => {
    const known = unchecked.get(reason);
    if (known) known.count++; else unchecked.set(reason, { reason, path, count: 1 });
  };
  /** Runs `work`. If the file cannot be read, notes why and returns null. */
  const attempt = async <T>(path: string[], work: () => Promise<T>): Promise<T | null> => {
    try { return await work(); } catch (e) {
      if (!(e instanceof Unreadable)) throw e;
      skip(e.reason, path);
      return null;
    }
  };

  async function look(item: Item, path: string[]): Promise<void> {
    if (performance.now() > deadline) throw new Stop("timeout", path);
    const name = path.at(-1)!, head = await attempt(path, () => item.read(HEAD_BYTES));
    if (head && head.length !== Math.min(item.size, HEAD_BYTES)) skip("broken", path); // the archive lies about the size
    // When the contents cannot be read, the name still tells something.
    const content = head ? contentKind(head, Math.max(item.size, head.length)) : "other", named = nameKind(name);

    const disguised = isDisguised(name, content), suspicious = content === "windows-program" && await isSuspicious(item, path);
    if (disguised) find("disguised", path);
    if (suspicious) find("suspicious-program", path);
    const kind = RUNS.has(content) ? content : named;
    if (RUNS.has(kind) && !disguised && !suspicious) find(kind === "windows-program" ? "program" : kind as Finding["code"], path);

    // Some tools find an archive by its end alone, whatever stands in front.
    if (content === "zip" || head?.length && content === "other" && extension(name) === "zip") await lookInside(item, path);
    else if (content === "archive" || head && content === "other" && named === "archive") skip("unsupported", path);
  }

  async function isSuspicious(item: Item, path: string[]): Promise<boolean> {
    const program = item.size > MAX_PROGRAM ? null : await attempt(path, () => item.read(MAX_PROGRAM + 1));
    if (item.size > MAX_PROGRAM || program && program.length > MAX_PROGRAM) { skip("too-large", path); return false; }
    if (!program) return false;
    const vector = features(program);
    if (!vector) { skip("broken", path); return false; }
    const loaded = await model(AbortSignal.timeout(Math.max(0, Math.ceil(deadline - performance.now())))).catch(() => null);
    if (!loaded) { skip("no-model", path); return false; }
    return score(loaded, vector) > THRESHOLD;
  }

  async function lookInside(item: Item, path: string[]): Promise<void> {
    if (path.length > MAX_DEPTH || !item.blob && item.size > MAX_NESTED) return skip("too-large", path);
    const archive = await attempt(path, async () => openZip(item.blob ?? new Blob([await item.read(MAX_NESTED) as Uint8Array<ArrayBuffer>]), entriesLeft));
    if (!archive) return;
    if (archive.broken) skip("broken", path);
    if (archive.more) skip("too-large", path);
    entriesLeft -= archive.entries.length;
    for (const entry of archive.entries) {
      if (entry.name.endsWith("/") && !entry.size) continue; // a folder
      const read = async (max: number) => {
        const b = await archive.read(entry, Math.min(max, bytesLeft));
        bytesLeft -= b.length;
        if (!bytesLeft) throw new Stop("too-large", path);
        return b;
      };
      await look({ size: entry.size, read }, [...path, entry.name]);
    }
  }

  try {
    await look({ size: file.size, read: async (max) => new Uint8Array(await file.slice(0, max).arrayBuffer()), blob: file }, [name]);
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
    skip(e.reason, e.path);
  }
  const found = [...findings.values()].sort((a, b) => Number(b.level === "threat") - Number(a.level === "threat"));
  return { verdict: found[0]?.level ?? (unchecked.size ? "unchecked" : "nothing-found"), findings: found, unchecked: [...unchecked.values()] };
}
