import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";
import { lynkSignature, lynkSignatureV2 } from "../src/core.js";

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
    LYNK_BLOCK_MONTHLY: "block-bulanan",
    LYNK_BLOCK_PERMANENT: "block-permanen",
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

test("ping Test URL Lynk 200 tanpa signature, pembayaran tetap ketat", async () => {
  const env = makeEnv();
  const raw = (body, headers = {}) => worker.fetch(new Request(
    "https://backend.test/webhooks/lynk",
    { method: "POST", headers, body }), env);
  // Varian ping: event test, body kosong, form, JSON tanpa field pembayaran.
  for (const [body, headers] of [
    [JSON.stringify({ event: "test_event" }), { "content-type": "application/json" }],
    ["", {}],
    ["event=test_event", { "content-type": "application/x-www-form-urlencoded" }],
    [JSON.stringify({}), { "content-type": "application/json" }],
    [JSON.stringify({ data: { event: "test_event" } }), { "content-type": "application/json" }],
  ]) {
    const r = await raw(body, headers);
    assert.equal(r.status, 200, body);
    assert.equal((await r.json()).test, true);
  }
  let r = await call(env, "GET", "/webhooks/lynk");
  assert.equal(r.status, 200);
  // Ping tetap 200 walau secret belum terisi (Test URL sebelum Merchant Key tampil).
  const envNoSecret = makeEnv(); delete envNoSecret.LYNK_MERCHANT_KEY;
  r = await worker.fetch(new Request("https://backend.test/webhooks/lynk",
    { method: "POST", body: "" }), envNoSecret);
  assert.equal(r.status, 200);
  // Pembayaran field kurang tetap 400, signature salah tetap 401.
  r = await call(env, "POST", "/webhooks/lynk", { event: "payment.received" });
  assert.equal(r.status, 400);
  r = await call(env, "POST", "/webhooks/lynk",
    { event: "payment.received", message_id: "M", data: { grandTotal: 9000, message_data: { refId: "R" } } },
    { "x-lynk-signature": "salah" });
  assert.equal(r.status, 401);
});

test("diagnostik webhook 400: bentuk tercatat, nilai tidak bocor", async () => {
  const env = makeEnv();
  const r = await call(env, "POST", "/webhooks/lynk",
    { event: "payment.received", customer: { email: "rahasia@example.com" },
      data: { message_data: { refId: "REF-RAHASIA" } } },
    { "x-lynk-signature": "sig-rahasia" });
  assert.equal(r.status, 400);
  const body = await r.json();
  assert.equal(body.diag.fields.refId, "string");
  assert.equal(body.diag.fields.messageId, null);
  assert.ok(body.diag.shape.includes("email:string(19)"));
  const text = JSON.stringify(body);
  assert.ok(!text.includes("rahasia@example.com") && !text.includes("REF-RAHASIA") && !text.includes("sig-rahasia"));
});

test("webhook resmi v2: totals customerPay, stale/tamper ditolak, TEST tidak fulfil", async () => {
  const env = makeEnv();
  let r = await call(env, "POST", "/auth/register",
    { email: "v2@example.com", password: "password-uji-123" });
  const { devToken } = await r.json();
  await call(env, "POST", "/auth/verify-email", { token: devToken });
  r = await call(env, "POST", "/auth/login",
    { email: "v2@example.com", password: "password-uji-123" });
  const me = await r.json();
  const auth = { authorization: `Bearer ${me.token}` };
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const { orderId } = await r.json();
  const payload = { event: "payment.received",
    data: { message_id: "MSG-V2-1", message_title: "",
      message_data: { refId: "REF-V2-1",
        items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }],
        totals: { grandTotal: 4600, customerPay: 9000, convenienceFee: -4400 } } } };
  const rawBody = JSON.stringify(payload);
  const ts = String(Math.floor(Date.now() / 1000));
  const sigV2 = await lynkSignatureV2(ts, rawBody, "test-merchant-key");
  const post = (body, headers) => worker.fetch(new Request(
    "https://backend.test/webhooks/lynk",
    { method: "POST", headers: { "content-type": "application/json", ...headers }, body }), env);
  // Timestamp basi ditolak walau signature benar untuk timestamp itu.
  const staleTs = String(Number(ts) - 3600);
  r = await post(rawBody, { "x-lynk-timestamp": staleTs,
    "x-lynk-signature-v2": await lynkSignatureV2(staleTs, rawBody, "test-merchant-key") });
  assert.equal(r.status, 401);
  // Body diubah sesudah signing ditolak.
  r = await post(rawBody.replace("9000", "9001"),
    { "x-lynk-timestamp": ts, "x-lynk-signature-v2": sigV2 });
  assert.equal(r.status, 401);
  // V2 benar + customerPay cocok harga (grandTotal terpotong fee) -> aktif.
  r = await post(rawBody, { "x-lynk-timestamp": ts, "x-lynk-signature-v2": sigV2 });
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/premium/status", null, auth);
  assert.equal((await r.json()).premium, true);
  // Sample Test URL signed: 200 test, tidak fulfil order tak dikenal.
  const testPayload = { event: "payment.received",
    data: { message_id: "MSG-TEST", message_title: "TEST Webhook POST",
      message_data: { refId: "REF-TEST", items: [],
        totals: { grandTotal: 59000, customerPay: 63400 } } } };
  const testRaw = JSON.stringify(testPayload);
  r = await post(testRaw, { "x-lynk-timestamp": ts,
    "x-lynk-signature-v2": await lynkSignatureV2(ts, testRaw, "test-merchant-key") });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).test, true);
});

test("CORS hanya origin WebView aplikasi + konfigurasi auth jujur", async () => {
  const env = makeEnv();
  let r = await worker.fetch(new Request("https://backend.test/auth/login", {
    method: "OPTIONS",
    headers: { origin: "https://tauri.localhost",
      "access-control-request-method": "POST",
      "access-control-request-headers": "content-type, authorization" },
  }), env);
  assert.equal(r.status, 204);
  assert.equal(r.headers.get("access-control-allow-origin"), "https://tauri.localhost");
  assert.match(r.headers.get("access-control-allow-headers"), /authorization/);

  r = await worker.fetch(new Request("https://backend.test/auth/config", {
    headers: { origin: "https://tauri.localhost" },
  }), env);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("access-control-allow-origin"), "https://tauri.localhost");
  assert.deepEqual(await r.json(), { google: false, email: false, checkout: true });

  r = await worker.fetch(new Request("https://backend.test/auth/config", {
    headers: { origin: "https://jahat.example" },
  }), env);
  assert.equal(r.headers.get("access-control-allow-origin"), null);
});

test("register tanpa email terkonfigurasi tidak membuat akun terjebak", async () => {
  const env = makeEnv();
  delete env.ALLOW_DEV_TOKENS;
  const r = await call(env, "POST", "/auth/register",
    { email: "terjebak@example.com", password: "password-uji-123" });
  assert.equal(r.status, 501);
  const r2 = await call(env, "POST", "/auth/login",
    { email: "terjebak@example.com", password: "password-uji-123" });
  assert.equal(r2.status, 401);
});

test("register ulang belum verifikasi mengganti password + token lama mati", async () => {
  const env = makeEnv();
  let r = await call(env, "POST", "/auth/register",
    { email: "ulang@example.com", password: "password-lama-123" });
  const first = (await r.json()).devToken;
  r = await call(env, "POST", "/auth/register",
    { email: "ulang@example.com", password: "password-baru-123" });
  const second = (await r.json()).devToken;
  assert.notEqual(first, second);
  r = await call(env, "POST", "/auth/verify-email", { token: first });
  assert.equal(r.status, 400);
  r = await call(env, "POST", "/auth/verify-email", { token: second });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/auth/login",
    { email: "ulang@example.com", password: "password-lama-123" });
  assert.equal(r.status, 401);
  r = await call(env, "POST", "/auth/login",
    { email: "ulang@example.com", password: "password-baru-123" });
  assert.equal(r.status, 200);
});
