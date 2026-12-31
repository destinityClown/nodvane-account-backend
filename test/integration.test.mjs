import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";
import { lynkSignature } from "../src/core.js";

// Shim D1 di atas SQLite lokal: bukti alur handler, bukan bukti
// Cloudflare produksi.
function makeEnv() {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  const stmt = (sql, params = []) => ({
    bind: (...p) => stmt(sql, p),
    first: async () => db.prepare(sql).get(...params) ?? null,
    run: async () => { db.prepare(sql).run(...params); return {}; },
    _sql: sql, _params: params,
  });
  return {
    DB: { prepare: (sql) => stmt(sql),
      batch: async (stmts) => { for (const s of stmts) db.prepare(s._sql).run(...s._params); } },
    ALLOW_DEV_TOKENS: "1",
    LYNK_MERCHANT_KEY: "test-merchant-key",
    LYNK_CHECKOUT_URL_MONTHLY: "https://lynk.id/contoh/premium-bulanan",
    LYNK_CHECKOUT_URL_PERMANENT: "https://lynk.id/contoh/premium-permanen",
    ADMIN_TOKEN: "test-admin",
  };
}
const call = (env, method, path, body, headers = {}) => worker.fetch(new Request(
  `https://backend.test${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body ? JSON.stringify(body) : undefined }), env);

test("alur akun -> premium webhook idempoten -> sync hapus", async () => {
  const env = makeEnv();
  let r = await call(env, "POST", "/auth/register",
    { email: "uji@example.com", password: "password-uji-123" });
  assert.equal(r.status, 202);
  const { devToken } = await r.json();
  r = await call(env, "POST", "/auth/login",
    { email: "uji@example.com", password: "password-uji-123" });
  assert.equal(r.status, 403); // belum verifikasi
  r = await call(env, "POST", "/auth/verify-email", { token: devToken });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/auth/login",
    { email: "uji@example.com", password: "password-uji-123" });
  assert.equal(r.status, 200);
  const me = await r.json();
  assert.equal(me.emailMasked, "u**@example.com");
  assert.equal(me.premium, false);
  const auth = { authorization: `Bearer ${me.token}` };

  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  assert.equal(r.status, 200);
  const { orderId, checkoutUrl } = await r.json();
  assert.ok(checkoutUrl.includes(`utm_content=${orderId}`));

  const payload = { event: "payment.received", message_id: "MSG-UJI-1",
    data: { grandTotal: 9000, message_data: { refId: "REF-UJI-1" },
      items: [{ utm_params: { utm_content: orderId } }] } };
  const sig = await lynkSignature(9000, "REF-UJI-1", "MSG-UJI-1", "test-merchant-key");
  r = await call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": "salah" });
  assert.equal(r.status, 401);
  r = await call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
  assert.equal((await r.json()).duplicate, true);
  r = await call(env, "GET", "/premium/status", null, auth);
  const st = await r.json();
  assert.equal(st.premium, true);
  assert.equal(st.plan, "monthly");
  assert.ok(st.graceUntil <= st.premiumUntil);

  const meta = { version: 1, cipher: "aes-256-gcm", salt: "a".repeat(22),
    nonce: "b".repeat(16),
    kdf: { name: "argon2id", memoryKiB: 65536, iterations: 3, parallelism: 1 } };
  r = await call(env, "PUT", "/sync/session",
    { ciphertext: Buffer.from("ciphertext-uji").toString("base64url"), metadata: meta }, auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, auth);
  assert.equal((await r.json()).exists, true);
  r = await call(env, "DELETE", "/sync/session", null, auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, auth);
  assert.equal(r.status, 404);
  assert.ok((await r.json()).deletedAt);

  // Refund manual mencabut Premium.
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId, reason: "refund uji" }, { "x-admin-token": "test-admin" });
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/premium/status", null, auth);
  assert.equal((await r.json()).premium, false);
});

test("tanpa konfigurasi pembayaran menjawab 501", async () => {
  const env = makeEnv();
  delete env.LYNK_MERCHANT_KEY;
  const r = await call(env, "POST", "/webhooks/lynk", { event: "payment.received" });
  assert.equal(r.status, 501);
});
