import type { Report } from "./scan.ts";
import type { Answer, Job } from "./worker.ts";

export type { Finding, Report, Unchecked } from "./scan.ts";

export interface ScanFileOptions {
  /** What the file is called. Needed unless it is a File, because the name decides what a double click does. */
  name?: string;
  /** Ends the scan. The promise is then rejected with the reason of the signal. */
  signal?: AbortSignal;
  /** Milliseconds. What was found by then is still reported. */
  timeout?: number;
  /** Where worker.js and model.bin are served, if your bundler does not place them by itself. */
  worker?: string | URL;
  /** Also for a newer model than the one that came with this version. If it cannot be read, or not within a third of the timeout, that one is used. */
  model?: string | URL;
}

/** How long a worker may overrun before it is ended from outside. */
const GRACE = 3_000;

/** Not every bundler keeps the address of the module. Then the options have to say where the files are. */
const bundledModel = () => { try { return [new URL("./model.bin", import.meta.url).href]; } catch { return []; } };

/** Scans run one after another, because each may need much memory for a moment. */
let last: Promise<unknown> = Promise.resolve();

/** Looks at a file inside the browser, without running it or sending it anywhere. */
export function scanFile(file: Blob, options: ScanFileOptions = {}): Promise<Report> {
  const { signal } = options;
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal!.reason); // at once, even if other scans come first
    if (signal?.aborted) return abort();
    signal?.addEventListener("abort", abort);
    last = last.then(() => run(file, options)).then(resolve, reject).finally(() => signal?.removeEventListener("abort", abort));
  });
}

function run(file: Blob, { name = file instanceof File ? file.name : "", signal, timeout = 30_000, worker, model }: ScanFileOptions): Promise<Report> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const job: Job = { file, name, timeout, models: [...(model ? [new URL(model, location.href).href] : []), ...bundledModel()] };
    const thread = worker ? new Worker(worker, { type: "module" }) : new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
    const end = () => { thread.terminate(); clearTimeout(timer); signal?.removeEventListener("abort", abort); };
    const abort = () => { end(); reject(signal!.reason); };
    let known: Report = { verdict: "unchecked", findings: [], unchecked: [] };
    const timer = setTimeout(() => {
      end();
      resolve({ ...known, unchecked: [...known.unchecked, { reason: "timeout", path: [name], count: 1 }] });
    }, timeout + GRACE);
    signal?.addEventListener("abort", abort);
    thread.onmessage = ({ data }: MessageEvent<Answer>) => {
      if ("report" in data && !data.done) { known = data.report; return; }
      end();
      if ("report" in data) resolve(data.report); else reject(new Error(data.error));
    };
    thread.onerror = (event) => { end(); reject(new Error(`The scan worker failed: ${event.message ?? "it could not be loaded"}`)); };
    thread.postMessage(job);
  });
}
