// Regenerasi paste-dashboard dari src/ + schema.sql.
// Jalankan: npm run build:paste
// Guard: test/paste.test.mjs membandingkan hasil generate dengan
// file di paste-dashboard; bundle basi = tes merah.
import { readFileSync, writeFileSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const CHUNK_MAX_CHARS = 5000;

const WORKER_HEADER = `// Nodvane backend Akun & Premium — SINGLE FILE siap paste dashboard Cloudflare Workers.
// Cara: Workers & Pages > Create > Worker > Edit code > hapus isi > paste file ini > Deploy.
// Binding wajib: D1 binding bernama DB (Settings > Bindings).
// Vars (bukan secret): GOOGLE_CLIENT_ID, LYNK_CHECKOUT_URL_MONTHLY, LYNK_CHECKOUT_URL_PERMANENT,
//   LYNK_BLOCK_MONTHLY, LYNK_BLOCK_PERMANENT, MAIL_FROM
// Secrets (Settings > Variables and Secrets, tipe Secret): LYNK_MERCHANT_KEY, BREVO_API_KEY (atau RESEND_API_KEY), ADMIN_TOKEN,
//   SYNC_ENCRYPTION_KEY (base64 32 byte; tanpa ini /auth/config sync=false dan PUT/GET /sync/session v2 menjawab 503)
// API key Lynk TIDAK dibutuhkan. Tanpa konfigurasi lengkap endpoint terkait menjawab 501.
// DIHASILKAN MEKANIS dari src/core.js + src/index.js oleh scripts/build-paste.mjs.
// JANGAN edit manual: ubah src/, lalu npm run build:paste.

`;

const SCHEMA_HEADER = `-- Nodvane D1 schema — paste di Cloudflare dashboard: D1 > database nodvane-account > Console > paste > Execute.
-- Jalankan SEKALI pada database kosong. Binding Worker harus bernama DB.
-- DIHASILKAN MEKANIS dari schema.sql oleh scripts/build-paste.mjs. JANGAN edit manual.

`;

export function buildPaste(core, index) {
  const coreBody = core.replace(/^export /gm, "");
  const indexBody = index.replace(/^import \{[\s\S]*?\} from "\.\/core\.js";\n/m, "");
  if (/^import /m.test(indexBody)) throw new Error("import tersisa di index.js");
  if (/^export (?!default)/m.test(coreBody)) throw new Error("export tersisa di core.js");
  return WORKER_HEADER + coreBody + "\n" + indexBody;
}
export function buildSchemaPaste(schema) {
  return SCHEMA_HEADER + schema;
}
export function chunkText(text, max = CHUNK_MAX_CHARS) {
  const chunks = [];
  let cur = "";
  for (const line of text.split(/(?<=\n)/)) {
    if (cur && cur.length + line.length > max) { chunks.push(cur); cur = ""; }
    cur += line;
  }
  if (cur) chunks.push(cur);
  return chunks;
}
export function generateAll(root = ROOT) {
  const core = readFileSync(join(root, "src/core.js"), "utf8");
  const index = readFileSync(join(root, "src/index.js"), "utf8");
  const schema = readFileSync(join(root, "schema.sql"), "utf8");
  const workerPaste = buildPaste(core, index);
  return { workerPaste, schemaPaste: buildSchemaPaste(schema),
    chunks: chunkText(workerPaste) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { workerPaste, schemaPaste, chunks } = generateAll();
  const dir = join(ROOT, "paste-dashboard");
  const chunkDir = join(dir, "chunks");
  mkdirSync(chunkDir, { recursive: true });
  for (const f of readdirSync(chunkDir)) rmSync(join(chunkDir, f));
  writeFileSync(join(dir, "worker-paste.js"), workerPaste);
  writeFileSync(join(dir, "schema-paste.sql"), schemaPaste);
  chunks.forEach((c, i) =>
    writeFileSync(join(chunkDir, `part-${String(i).padStart(2, "0")}.txt`), c));
  console.log(`worker-paste.js ${workerPaste.length} char, ${chunks.length} chunks, schema-paste.sql ${schemaPaste.length} char`);
}
