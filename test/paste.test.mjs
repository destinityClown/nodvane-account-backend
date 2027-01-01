import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { generateAll, CHUNK_MAX_CHARS } from "../scripts/build-paste.mjs";

test("paste-dashboard tidak basi: sama persis hasil generate dari src", () => {
  const { workerPaste, schemaPaste, chunks } = generateAll();
  const dir = new URL("../paste-dashboard/", import.meta.url);
  assert.equal(readFileSync(new URL("worker-paste.js", dir), "utf8"), workerPaste,
    "worker-paste.js basi: jalankan npm run build:paste");
  assert.equal(readFileSync(new URL("schema-paste.sql", dir), "utf8"), schemaPaste,
    "schema-paste.sql basi: jalankan npm run build:paste");
  const files = readdirSync(new URL("chunks/", dir)).sort();
  assert.equal(files.length, chunks.length);
  const joined = files.map((f) => readFileSync(new URL(`chunks/${f}`, dir), "utf8"));
  assert.equal(joined.join(""), workerPaste);
  for (const c of joined) assert.ok(c.length <= CHUNK_MAX_CHARS);
  // Bundle harus sintaks valid sebagai modul.
  assert.ok(workerPaste.includes("export default"));
  assert.ok(!/^import /m.test(workerPaste));
});
