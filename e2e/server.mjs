/** Serves dist/ and a page under a strict content policy, and the demo as it is. Remembers what was asked for. */
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";

const PAGE = `<!doctype html><title>Kanshiki</title><script type="module" src="/page.js"></script>`;
const SCRIPTS = {
  "/page.js": `import { scanFile } from "/dist/index.js"; import { describe } from "/dist/messages.js"; import * as numbers from "/numbers.js"; Object.assign(window, { scanFile, describe, numbers, ready: true });`,
  "/stuck.js": "for (;;);",
  "/half.js": `onmessage = ({ data: { name } }) => { postMessage({ report: { verdict: "threat", findings: [{ code: "disguised", level: "threat", path: [name], count: 1 }], unchecked: [] }, done: false }); for (;;); }`,
};
const TYPES = { js: "text/javascript", css: "text/css", html: "text/html" };
let asked = [], hidden = false;
const dist = (name) => readFile(new URL(`../dist/${name}`, import.meta.url));

createServer(async (request, response) => {
  const path = new URL(request.url, "http://localhost").pathname.replace(/^\/demo\/$/, "/demo/index.html").replace(/^\/demo\/dist\//, "/dist/"), demo = path.startsWith("/demo/");
  if (path === "/asked") { hidden = false; return response.end(JSON.stringify(asked.splice(0))); }
  if (path === "/hide") { hidden = true; return response.end(); } // from now on, the model that came with the library cannot be loaded
  asked.push(path);
  if (!demo) response.setHeader("content-security-policy", "default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'");
  response.setHeader("x-content-type-options", "nosniff");
  response.setHeader("content-type", TYPES[path === "/" ? "html" : path.split(".").pop()] ?? "application/octet-stream");
  try {
    if (hidden && path === "/dist/model.bin") throw new Error("hidden");
    if (path === "/silent.bin") return; // never answers
    if (path === "/slow.bin") return response.write((await dist("model.bin")).subarray(0, 100_000)); // begins, and never ends
    if (path === "/cut.bin") return response.end((await dist("model.bin")).subarray(0, 100_000));
    if (path === "/bundled.js") return response.end((await dist("index.js")).toString().replaceAll("import.meta.url", "undefined")); // what some bundlers leave of it
    response.end(path === "/" ? PAGE : SCRIPTS[path] ?? await readFile(new URL(demo || path.startsWith("/dist/") ? `..${path}` : `../test-results/built${path}`, import.meta.url)));
  } catch { response.writeHead(404).end("Not found"); }
}).listen(4173, "127.0.0.1");
