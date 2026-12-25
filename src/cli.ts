#!/usr/bin/env node
import { parseArgs } from "node:util";
import { updateModel } from "./update.ts";

const { values: { from, key: keys }, positionals: [to] } = parseArgs({ allowPositionals: true, options: { from: { type: "string" }, key: { type: "string", multiple: true } } });
if (!to || !from || !keys) {
  // With "=", because a key can begin with "-".
  console.error("Usage: file-scan-update <file> --from=<address of the signed model> --key=<public key> [--key=<spare public key>]");
  process.exit(2);
}
const { updated, serial, knowsUntil, problem } = await updateModel({ to, from, keys }), model = serial === undefined ? "no model" : `model ${serial}, which knows malware until ${knowsUntil}`;
if (updated) console.log(`Updated to ${model}`);
else if (problem === undefined) console.log(`Up to date with ${model}`);
if (problem !== undefined) {
  console.error(updated ? problem : `Still ${model}. ${problem}`);
  process.exitCode = 1;
}
