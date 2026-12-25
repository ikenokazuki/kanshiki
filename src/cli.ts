#!/usr/bin/env node
import { parseArgs } from "node:util";
import { updateModel } from "./update.ts";

const { values: { from, key: keys }, positionals: [to] } = parseArgs({ allowPositionals: true, options: { from: { type: "string" }, key: { type: "string", multiple: true } } });
if (!to || !from || !keys) {
  console.error("Usage: file-scan-update <file> --from <address of the signed model> --key <public key> [--key <spare public key>]");
  process.exit(2);
}
const { updated, serial, knowsUntil, problem } = await updateModel({ to, from, keys }), model = `model ${serial}, which knows malware until ${knowsUntil}`;
if (problem === undefined) console.log(`${updated ? "Updated to" : "Up to date with"} ${model}`);
else {
  console.error(`Still ${model}. ${problem}`);
  process.exitCode = 1;
}
