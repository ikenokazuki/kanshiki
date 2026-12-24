/** Runs scan() in a Web Worker of its own. A hostile file can at worst keep that worker busy, and index.ts then ends it. */
import { unpackModel } from "./model.ts";
import { type Report, scan } from "./scan.ts";

export interface Job { file: Blob; name: string; timeout: number; model: string }
/** What is known so far comes before the end, so that it is not lost if the worker has to be ended. */
export type Answer = { report: Report; done: boolean } | { error: string };

const worker = globalThis as unknown as { onmessage: (event: MessageEvent<Job>) => void; postMessage: (answer: Answer) => void };

worker.onmessage = async ({ data: { file, name, timeout, model } }) => {
  let loaded: ReturnType<typeof unpackModel> | undefined;
  const load = async (signal: AbortSignal) => {
    const response = await fetch(model, { signal });
    if (!response.ok) throw new Error(`${response.status} ${model}`);
    return unpackModel(new Uint8Array(await response.arrayBuffer()));
  };
  try {
    const report = await scan(file, { name, timeout, model: (signal) => loaded ??= load(signal), onProgress: (report) => worker.postMessage({ report, done: false }) });
    worker.postMessage({ report, done: true });
  } catch (e) { worker.postMessage({ error: String(e) }); }
};
