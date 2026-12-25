/** Runs scan() in a Web Worker of its own. A hostile file can at worst keep that worker busy, and index.ts then ends it. */
import { type Model, unpackModel } from "./model.ts";
import { type Report, scan } from "./scan.ts";

/** `models`: where to look for the model. The first one that can be read is used. */
export interface Job { file: Blob; name: string; timeout: number; models: string[] }
/** What is known so far comes before the end, so that it is not lost if the worker has to be ended. */
export type Answer = { report: Report; done: boolean } | { error: string };

const worker = globalThis as unknown as { onmessage: (event: MessageEvent<Job>) => void; postMessage: (answer: Answer) => void };

worker.onmessage = async ({ data: { file, name, timeout, models } }) => {
  let loaded: ReturnType<typeof unpackModel> | undefined;
  const load = async (signal: AbortSignal): Promise<Model> => {
    let problem: unknown = new Error("Nobody said where the model is");
    for (const [i, url] of models.entries()) {
      try {
        // An address that never answers must leave time for the next one.
        const response = await fetch(url, { signal: i < models.length - 1 ? AbortSignal.timeout(timeout / 3) : signal });
        if (!response.ok) throw new Error(`${response.status} ${url}`);
        return await unpackModel(new Uint8Array(await response.arrayBuffer()));
      } catch (e) { problem = e; }
    }
    throw problem;
  };
  try {
    const report = await scan(file, { name, timeout, model: (signal) => loaded ??= load(signal), onProgress: (report) => worker.postMessage({ report, done: false }) });
    worker.postMessage({ report, done: true });
  } catch (e) { worker.postMessage({ error: String(e) }); }
};
