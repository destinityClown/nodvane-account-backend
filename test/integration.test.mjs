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
    all: async () => ({ results: db.prepare(sql).all(...params) }),
    run: async () => { db.prepare(sql).run(...params); return {}; },
    _sql: sql, _params: params,
  });
  return {
    _db: db,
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

async function makeUser(env, email) {
  let r = await call(env, "POST", "/auth/register", { email, password: "password-uji-123" });
  const { devToken } = await r.json();
  await call(env, "POST", "/auth/verify-email", { token: devToken });
  r = await call(env, "POST", "/auth/login", { email, password: "password-uji-123" });
  const me = await r.json();
  return { me, auth: { authorization: `Bearer ${me.token}` } };
}
const BLOCKS = { monthly: "block-bulanan", permanent: "block-permanen" };
// Secret sync dummy harness: base64 32 byte, BUKAN nilai produksi.
const SYNC_SECRET = Buffer.alloc(32, 7).toString("base64");
const PRICES = { monthly: 9000, permanent: 49000 };
async function payOrder(env, orderId, plan, msg, extra = {}) {
  const payload = { event: "payment.received", message_id: msg,
    data: { grandTotal: PRICES[plan], message_data: { refId: `REF-${msg}` },
      items: [{ uuid: BLOCKS[plan], utm_params: { utm_content: orderId } }] }, ...extra };
  const sig = await lynkSignature(PRICES[plan], `REF-${msg}`, msg, "test-merchant-key");
  return call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
}
async function checkoutPay(env, auth, plan, msg) {
  const r = await call(env, "POST", "/premium/checkout", { plan }, auth);
  assert.equal(r.status, 200, plan);
  const { orderId } = await r.json();
  const w = await payOrder(env, orderId, plan, msg);
  assert.equal(w.status, 200, msg);
  return orderId;
}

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
      items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } };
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

  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const payloadSesi = JSON.stringify({ accounts: ["sesi-uji-utama"] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-utama-123456", payload: payloadSesi }, auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 1);
  r = await call(env, "GET", "/sync/session", null, auth);
  const sesi = await r.json();
  assert.equal(sesi.payload, payloadSesi);
  assert.equal(sesi.linkId, "link-utama-123456");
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
  assert.equal(r.headers.get("cache-control"), "no-store");
  assert.deepEqual(await r.json(), { google: false, googleClientId: null, email: false,
    checkoutMonthly: true, checkoutPermanent: true, checkout: true, sync: false });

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

test("pre-hijack: register ulang belum verifikasi TIDAK menimpa password", async () => {
  const env = makeEnv();
  // Pemilik mendaftar, penyerang mendaftar ulang email sama dengan
  // password penyerang sebelum pemilik memverifikasi.
  let r = await call(env, "POST", "/auth/register",
    { email: "ulang@example.com", password: "password-pemilik-123" });
  const first = (await r.json()).devToken;
  r = await call(env, "POST", "/auth/register",
    { email: "ulang@example.com", password: "password-penyerang-123" });
  assert.equal(r.status, 202);
  const second = (await r.json()).devToken;
  assert.notEqual(first, second);
  // Hanya kode baru yang hidup; pemilik verifikasi dari emailnya.
  r = await call(env, "POST", "/auth/verify-email", { token: first });
  assert.equal(r.status, 400);
  r = await call(env, "POST", "/auth/verify-email", { token: second });
  assert.equal(r.status, 200);
  // Password penyerang ditolak, password pemilik tetap berlaku.
  r = await call(env, "POST", "/auth/login",
    { email: "ulang@example.com", password: "password-penyerang-123" });
  assert.equal(r.status, 401);
  r = await call(env, "POST", "/auth/login",
    { email: "ulang@example.com", password: "password-pemilik-123" });
  assert.equal(r.status, 200);
});

test("config per-plan + googleClientId publik + no-store health/config", async () => {
  const env = makeEnv();
  delete env.LYNK_CHECKOUT_URL_PERMANENT;
  delete env.LYNK_BLOCK_PERMANENT;
  let r = await call(env, "GET", "/health");
  assert.equal(r.headers.get("cache-control"), "no-store");
  r = await call(env, "GET", "/auth/config");
  assert.equal(r.headers.get("cache-control"), "no-store");
  assert.deepEqual(await r.json(), { google: false, googleClientId: null, email: false,
    checkoutMonthly: true, checkoutPermanent: false, checkout: true, sync: false });
  env.GOOGLE_CLIENT_ID = "123-abc.apps.googleusercontent.com";
  r = await call(env, "GET", "/auth/config");
  const cfg = await r.json();
  assert.equal(cfg.google, true);
  assert.equal(cfg.googleClientId, "123-abc.apps.googleusercontent.com");
  // Checkout monthly jalan walau permanent belum terkonfigurasi;
  // checkout permanent 501 jujur.
  const { auth } = await makeUser(env, "perplan@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, auth);
  assert.equal(r.status, 501);
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  assert.equal(r.status, 200);
  // Merchant key hilang: dua plan mati.
  delete env.LYNK_MERCHANT_KEY;
  r = await call(env, "GET", "/auth/config");
  const cfg2 = await r.json();
  assert.equal(cfg2.checkoutMonthly, false);
  assert.equal(cfg2.checkout, false);
});

test("refund: hanya paid, idempoten, entitlement hitung ulang dari paid tersisa", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "refund@example.com");
  const admin = { "x-admin-token": "test-admin" };
  // Order pending tidak bisa di-refund.
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const pendingId = (await r.json()).orderId;
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: pendingId }, admin);
  assert.equal(r.status, 409);
  // Dua bulanan bertumpuk ~60 hari; refund satu -> sisa ~30 hari.
  const o1 = await checkoutPay(env, auth, "monthly", "MSG-R1");
  const o2 = await checkoutPay(env, auth, "monthly", "MSG-R2");
  r = await call(env, "GET", "/premium/status", null, auth);
  let st = await r.json();
  const now = Math.floor(Date.now() / 1000);
  assert.ok(st.premiumUntil > now + 59 * 86400, st.premiumUntil);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: o1, reason: "refund" }, admin);
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  assert.ok(st.premiumUntil > now + 29 * 86400 && st.premiumUntil < now + 31 * 86400,
    st.premiumUntil);
  // Idempoten: refund order sama lagi tidak mengubah apa pun.
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: o1 }, admin);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).alreadyRefunded, true);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  // Refund sisa terakhir -> premium mati.
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: o2 }, admin);
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, false);
});

test("refund permanen jatuh kembali ke bulanan paid; permanen dobel diblokir", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "permanen@example.com");
  const admin = { "x-admin-token": "test-admin" };
  await checkoutPay(env, auth, "monthly", "MSG-P1");
  // Checkout permanen pending dobel: order sama dipakai ulang.
  let r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, auth);
  const perm1 = await r.json();
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, auth);
  const perm2 = await r.json();
  assert.equal(perm2.orderId, perm1.orderId);
  assert.equal(perm2.reused, true);
  r = await payOrder(env, perm1.orderId, "permanent", "MSG-P2");
  assert.equal(r.status, 200);
  let st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.plan, "permanent");
  // Permanen aktif: checkout permanen maupun bulanan 409.
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, auth);
  assert.equal(r.status, 409);
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  assert.equal(r.status, 409);
  // Refund permanen -> bulanan yang masih paid hidup lagi.
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: perm1.orderId }, admin);
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  assert.equal(st.plan, "monthly");
});

test("admin rate limit: 20 token salah mengunci IP", async () => {
  const env = makeEnv();
  for (let i = 0; i < 20; i++) {
    const r = await call(env, "POST", "/admin/premium/revoke",
      { orderId: "x" }, { "x-admin-token": "salah" });
    assert.equal(r.status, 401, i);
  }
  let r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "salah" });
  assert.equal(r.status, 429);
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "test-admin" });
  assert.equal(r.status, 429);
});

test("webhook fail-closed: blockId hilang/salah + rejected bisa diproses ulang sekali", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "failclosed@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const { orderId } = await r.json();
  const send = async (items, total = 9000) => {
    const payload = { event: "payment.received", message_id: "MSG-FC1",
      data: { grandTotal: total, message_data: { refId: "REF-FC1" }, items } };
    const sig = await lynkSignature(total, "REF-FC1", "MSG-FC1", "test-merchant-key");
    return call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
  };
  // blockId hilang walau block terkonfigurasi -> ditolak.
  r = await send([{ utm_params: { utm_content: orderId } }]);
  assert.equal(r.status, 422);
  // blockId salah -> ditolak (message sama, bukan duplicate permanen).
  r = await send([{ uuid: "block-lain", utm_params: { utm_content: orderId } }]);
  assert.equal(r.status, 422);
  // Jumlah di bawah harga (rupiah utuh: 1000 = Rp1.000) -> ditolak.
  r = await send([{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }], 1000);
  assert.equal(r.status, 422);
  r = await send([{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }], 100);
  assert.equal(r.status, 422);
  let st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, false);
  // Delivery ulang yang benar: uuid internal item berbeda, slug
  // block terkonfigurasi hadir di field block_id -> aktif sekali.
  r = await send([{ uuid: "uuid-internal-lain", block_id: "block-bulanan",
    utm_params: { utm_content: orderId } }]);
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  const until = st.premiumUntil;
  r = await send([{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }]);
  assert.equal((await r.json()).duplicate, true);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premiumUntil, until);
});

test("webhook: order expired dan user terhapus ditolak aktivasi", async () => {
  const env = makeEnv();
  const a = await makeUser(env, "expired@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, a.auth);
  const { orderId } = await r.json();
  // payment.expired menutup order, payment.received sesudahnya ditolak.
  const expPayload = { event: "payment.expired", message_id: "MSG-EXP1",
    data: { grandTotal: 9000, message_data: { refId: "REF-EXP1" },
      items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } };
  const expSig = await lynkSignature(9000, "REF-EXP1", "MSG-EXP1", "test-merchant-key");
  r = await call(env, "POST", "/webhooks/lynk", expPayload, { "x-lynk-signature": expSig });
  assert.equal(r.status, 200);
  r = await payOrder(env, orderId, "monthly", "MSG-EXP2");
  assert.equal(r.status, 422);
  let st = await (await call(env, "GET", "/premium/status", null, a.auth)).json();
  assert.equal(st.premium, false);
  // Pending lewat 7 hari ditolak + ditandai expired.
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, a.auth);
  const old = (await r.json()).orderId;
  env._db.prepare("UPDATE orders SET created_at=created_at-? WHERE id=?")
    .run(8 * 86400, old);
  r = await payOrder(env, old, "monthly", "MSG-EXP3");
  assert.equal(r.status, 422);
  // User terhapus: webhook tidak mengaktifkan.
  const b = await makeUser(env, "hapus@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, b.auth);
  const delOrder = (await r.json()).orderId;
  r = await call(env, "DELETE", "/account", null, b.auth);
  assert.equal(r.status, 200);
  r = await payOrder(env, delOrder, "monthly", "MSG-DEL1");
  assert.equal(r.status, 422);
  const row = env._db.prepare("SELECT status FROM orders WHERE id=?").get(delOrder);
  assert.equal(row.status, "pending");
  const ent = env._db.prepare("SELECT COUNT(*) c FROM entitlements").get();
  assert.equal(ent.c, 0);
});

test("GET /premium/orders/:id hanya milik sendiri + kategori alasan", async () => {
  const env = makeEnv();
  const a = await makeUser(env, "order-a@example.com");
  const b = await makeUser(env, "order-b@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, a.auth);
  const { orderId } = await r.json();
  r = await call(env, "GET", `/premium/orders/${orderId}`, null, a.auth);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("cache-control"), "no-store");
  let body = await r.json();
  assert.deepEqual(
    { status: body.status, reason: body.reason, plan: body.plan, priceIdr: body.priceIdr },
    { status: "pending", reason: "awaiting_payment", plan: "monthly", priceIdr: 9000 });
  // Orang lain dan tanpa auth tidak bisa melihat.
  r = await call(env, "GET", `/premium/orders/${orderId}`, null, b.auth);
  assert.equal(r.status, 404);
  r = await call(env, "GET", `/premium/orders/${orderId}`);
  assert.equal(r.status, 401);
  r = await payOrder(env, orderId, "monthly", "MSG-ORD1");
  assert.equal(r.status, 200);
  body = await (await call(env, "GET", `/premium/orders/${orderId}`, null, a.auth)).json();
  assert.equal(body.status, "paid");
  assert.equal(body.reason, null);
  assert.ok(body.paidAt);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId },
    { "x-admin-token": "test-admin" });
  assert.equal(r.status, 200);
  body = await (await call(env, "GET", `/premium/orders/${orderId}`, null, a.auth)).json();
  assert.equal(body.status, "refunded");
  assert.equal(body.reason, "refunded");
});

test("batas body dan password maksimum", async () => {
  const env = makeEnv();
  let r = await call(env, "POST", "/auth/register",
    { email: "panjang@example.com", password: "x".repeat(257) });
  assert.equal(r.status, 400);
  r = await call(env, "POST", "/auth/login",
    { email: "panjang@example.com", password: "x".repeat(257) });
  assert.equal(r.status, 400);
  r = await call(env, "POST", "/auth/register",
    { email: "besar@example.com", password: "password-uji-123", pad: "y".repeat(70000) });
  assert.equal(r.status, 413);
  r = await worker.fetch(new Request("https://backend.test/webhooks/lynk",
    { method: "POST", body: "z".repeat(300000) }), env);
  assert.equal(r.status, 413);
});

test("Resend menggantung: timeout, register jujur failed", async () => {
  const env = makeEnv();
  delete env.ALLOW_DEV_TOKENS;
  env.RESEND_API_KEY = "test-resend";
  env.MAIL_FROM = "Nodvane <no-reply@example.com>";
  env.FETCH_TIMEOUT_MS = "100";
  const origFetch = globalThis.fetch;
  globalThis.fetch = (url, init) => new Promise((_, reject) => {
    init.signal.addEventListener("abort", () => reject(new Error("aborted")));
  });
  try {
    const t0 = Date.now();
    const r = await call(env, "POST", "/auth/register",
      { email: "timeout@example.com", password: "password-uji-123" });
    assert.equal(r.status, 202);
    assert.equal((await r.json()).emailDelivery, "failed");
    assert.ok(Date.now() - t0 < 3000);
  } finally { globalThis.fetch = origFetch; }
});

test("Brevo single-sender: config email true + kirim bentuk API benar", async () => {
  const env = makeEnv();
  delete env.ALLOW_DEV_TOKENS;
  env.BREVO_API_KEY = "test-brevo";
  env.MAIL_FROM = "Nodvane <pengirim@example.com>";
  let r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).email, true);
  const origFetch = globalThis.fetch;
  let seen = null;
  globalThis.fetch = async (url, init) => {
    seen = { url: String(url), headers: init.headers, body: JSON.parse(init.body) };
    return new Response(JSON.stringify({ messageId: "uji" }), { status: 201 });
  };
  try {
    r = await call(env, "POST", "/auth/register",
      { email: "brevo@example.com", password: "password-uji-123" });
    assert.equal(r.status, 202);
    assert.equal((await r.json()).emailDelivery, "queued");
  } finally { globalThis.fetch = origFetch; }
  assert.equal(seen.url, "https://api.brevo.com/v3/smtp/email");
  assert.equal(seen.headers["api-key"], "test-brevo");
  assert.deepEqual(seen.body.sender, { name: "Nodvane", email: "pengirim@example.com" });
  assert.deepEqual(seen.body.to, [{ email: "brevo@example.com" }]);
  assert.match(seen.body.textContent, /Kode Nodvane:/);
});

test("Google JWKS: kid tak dikenal refresh sekali, timeout 502", async () => {
  const env = makeEnv();
  env.GOOGLE_CLIENT_ID = "client-uji";
  env.FETCH_TIMEOUT_MS = "100";
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const makeKey = async (kid) => {
    const pair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return { kid, pair, jwk: { ...jwk, kid, alg: "RS256", use: "sig" } };
  };
  const sign = async (key, email) => {
    const head = b64({ alg: "RS256", kid: key.kid, typ: "JWT" });
    const payload = b64({ aud: "client-uji", iss: "https://accounts.google.com",
      exp: Math.floor(Date.now() / 1000) + 3600, email, email_verified: true,
      sub: `sub-${email}` });
    const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key.pair.privateKey,
      new TextEncoder().encode(`${head}.${payload}`));
    return `${head}.${payload}.${Buffer.from(sig).toString("base64url")}`;
  };
  const keyA = await makeKey("kid-a");
  const keyB = await makeKey("kid-b");
  let served = [keyA.jwk];
  let fetches = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    fetches++;
    return new Response(JSON.stringify({ keys: served }),
      { headers: { "content-type": "application/json" } });
  };
  try {
    let r = await call(env, "POST", "/auth/google",
      { idToken: await sign(keyA, "ga@example.com") });
    assert.equal(r.status, 200);
    const fetchesAfterA = fetches;
    // Rotasi: cache segar hanya punya kid-a, token kid-b harus
    // memicu satu refresh lalu lolos.
    served = [keyB.jwk];
    r = await call(env, "POST", "/auth/google",
      { idToken: await sign(keyB, "gb@example.com") });
    assert.equal(r.status, 200);
    assert.equal(fetches, fetchesAfterA + 1);
    // JWKS menggantung saat refresh kid asing -> 502, bukan hang.
    globalThis.fetch = (url, init) => new Promise((_, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")));
    });
    const foreign = await sign({ ...keyB, kid: "kid-asing" }, "gc@example.com");
    const t0 = Date.now();
    r = await call(env, "POST", "/auth/google", { idToken: foreign });
    assert.equal(r.status, 502);
    assert.ok(Date.now() - t0 < 3000);
  } finally { globalThis.fetch = origFetch; }
});

test("checkout anti-dobel: monthly reuse, plan constructor 400, config invalid", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "dobel@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "constructor" }, auth);
  assert.equal(r.status, 400);
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const first = await r.json();
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const second = await r.json();
  assert.equal(second.orderId, first.orderId);
  assert.equal(second.reused, true);
  // URL sampah: config false, checkout 501 bukan 500.
  env.LYNK_CHECKOUT_URL_MONTHLY = "bukan-url";
  r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).checkoutMonthly, false);
  // Block kedua plan sama = salah paste, tidak siap.
  env.LYNK_CHECKOUT_URL_MONTHLY = "https://lynk.id/contoh/premium-bulanan";
  env.LYNK_BLOCK_PERMANENT = env.LYNK_BLOCK_MONTHLY;
  r = await call(env, "GET", "/auth/config");
  const cfg = await r.json();
  assert.equal(cfg.checkoutMonthly, false);
  assert.equal(cfg.checkoutPermanent, false);
});

test("order rejected terlihat pemilik + admin tandai refund expired", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "reject@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const { orderId } = await r.json();
  // Bayar kurang: webhook rejected, order tetap pending + reason.
  const payload = { event: "payment.received", message_id: "msg-kurang",
    data: { grandTotal: 1000, message_data: { refId: "REF-kurang" },
      items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } };
  const sig = await lynkSignature(1000, "REF-kurang", "msg-kurang", "test-merchant-key");
  r = await call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
  assert.equal(r.status, 422);
  r = await call(env, "GET", `/premium/orders/${orderId}`, null, auth);
  const order = await r.json();
  assert.equal(order.status, "pending");
  assert.equal(order.reason, "payment_rejected");
  // Expired dibayar telat lalu refund manual: admin tandai refunded.
  env._db.prepare("UPDATE orders SET status='expired' WHERE id=?").run(orderId);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId },
    { "x-admin-token": "test-admin" });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).noEntitlement, true);
  r = await call(env, "GET", `/premium/orders/${orderId}`, null, auth);
  assert.equal((await r.json()).status, "refunded");
});

test("gerbang tes Rp1: hanya monthly + env tes, block tetap wajib", async () => {
  const env = makeEnv();
  const payAmount = async (orderId, amount, block, msg) => {
    const payload = { event: "payment.received", message_id: msg,
      data: { message_data: { refId: `REF-${msg}`,
        totals: { grandTotal: amount, customerPay: amount },
        items: [{ uuid: block, utm_params: { utm_content: orderId } }] } } };
    const sig = await lynkSignature(amount, `REF-${msg}`, msg, "test-merchant-key");
    return call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
  };
  // Tanpa env tes: nominal Rp1 monthly ditolak, Premium tidak aktif.
  const u1 = await makeUser(env, "tesrp1@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, u1.auth);
  const { orderId } = await r.json();
  r = await payAmount(orderId, 1, "block-bulanan", "msg-rp1-tanpa-env");
  assert.equal(r.status, 422);
  r = await call(env, "GET", "/premium/status", null, u1.auth);
  assert.equal((await r.json()).premium, false);
  // Env tes tidak valid (0 / bukan angka): tetap ditolak.
  env.LYNK_TEST_MIN_AMOUNT_IDR = "0";
  r = await payAmount(orderId, 1, "block-bulanan", "msg-rp1-env-nol");
  assert.equal(r.status, 422);
  // Dengan env tes = 1: nominal Rp1 monthly diterima + Premium aktif.
  env.LYNK_TEST_MIN_AMOUNT_IDR = "1";
  r = await payAmount(orderId, 1, "block-bulanan", "msg-rp1-env-tes");
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/premium/status", null, u1.auth);
  const st = await r.json();
  assert.equal(st.premium, true);
  assert.equal(st.plan, "monthly");
  // Block salah tetap ditolak walau env tes aktif.
  const u2 = await makeUser(env, "tesrp1block@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, u2.auth);
  const o2 = (await r.json()).orderId;
  r = await payAmount(o2, 1, "block-salah", "msg-rp1-block-salah");
  assert.equal(r.status, 422);
  r = await call(env, "GET", "/premium/status", null, u2.auth);
  assert.equal((await r.json()).premium, false);
  // Plan permanen tidak ikut longgar: Rp1 permanen ditolak.
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, u2.auth);
  const o3 = (await r.json()).orderId;
  r = await payAmount(o3, 1, "block-permanen", "msg-rp1-permanen");
  assert.equal(r.status, 422);
  r = await call(env, "GET", "/premium/status", null, u2.auth);
  assert.equal((await r.json()).premium, false);
});

test("sync v2: taut pertama, update link sama, link beda 409 utuh, isolasi user", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u1 = await makeUser(env, "syncv2-1@example.com");
  const payloadA = JSON.stringify({ accounts: ["enam-akun"], token: "TOKEN-RAHASIA-A" });
  const payloadA2 = JSON.stringify({ accounts: ["enam-akun", "baru"], token: "TOKEN-RAHASIA-A2" });
  const payloadB = JSON.stringify({ accounts: ["sepuluh-akun"] });
  // Belum ada sesi: 404 pesan kontrak.
  let r = await call(env, "GET", "/sync/session", null, u1.auth);
  assert.equal(r.status, 404);
  assert.equal((await r.json()).error, "belum ada sesi tersimpan");
  // PUT pertama akun kosong: 200 blobVersion 1.
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-set-enam-1234", payload: payloadA }, u1.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 1);
  // Ciphertext tersimpan bukan plaintext, token tidak bocor di DB.
  const rowA = env._db.prepare("SELECT ciphertext,metadata FROM sync_blobs").get();
  assert.notEqual(rowA.ciphertext, payloadA);
  assert.ok(!rowA.ciphertext.includes("TOKEN-RAHASIA-A"));
  assert.ok(!rowA.metadata.includes("TOKEN-RAHASIA-A"));
  assert.deepEqual(Object.keys(JSON.parse(rowA.metadata)).sort(),
    ["aad", "accounts", "cipher", "linkId", "nonce", "v"]);
  // GET terdekripsi sama persis.
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  let got = await r.json();
  assert.equal(got.payload, payloadA);
  assert.equal(got.linkId, "link-set-enam-1234");
  assert.equal(got.blobVersion, 1);
  assert.ok(got.updatedAt);
  // Update link sama: version naik, GET payload baru.
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-set-enam-1234", payload: payloadA2 }, u1.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 2);
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  got = await r.json();
  assert.equal(got.payload, payloadA2);
  assert.equal(got.blobVersion, 2);
  // Link beda: 409 sesi sudah tertaut, blob + version utuh, audit.
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-set-sepuluh-99", payload: payloadB }, u1.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "sesi sudah tertaut");
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  got = await r.json();
  assert.equal(got.payload, payloadA2);
  assert.equal(got.blobVersion, 2);
  const audit = env._db.prepare(
    "SELECT COUNT(*) c FROM audit_log WHERE action='sync_put_conflict'").get();
  assert.equal(audit.c, 1);
  // Audit tidak memuat isi sesi.
  const auditText = JSON.stringify(env._db.prepare(
    "SELECT action,detail FROM audit_log").all());
  assert.ok(!auditText.includes("TOKEN-RAHASIA"));
  // User lain tidak bisa baca blob user ini; akun kosongnya
  // sendiri bisa menaut set-nya tanpa menyentuh blob u1.
  const u2 = await makeUser(env, "syncv2-2@example.com");
  r = await call(env, "GET", "/sync/session", null, u2.auth);
  assert.equal(r.status, 404);
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-set-sepuluh-99", payload: payloadB }, u2.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  assert.equal((await r.json()).payload, payloadA2);
  // DELETE eksplisit membuka tautan: PUT link baru boleh, v1 lagi.
  r = await call(env, "DELETE", "/sync/session", null, u1.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  assert.equal(r.status, 404);
  assert.ok((await r.json()).deletedAt);
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-set-sepuluh-99", payload: payloadB }, u1.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 1);
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  assert.equal((await r.json()).payload, payloadB);
});

test("sync v2: blob legacy passphrase PUT 409 GET 410 utuh sampai DELETE", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "synclegacy@example.com");
  const userId = env._db.prepare("SELECT id FROM users WHERE email=?")
    .get("synclegacy@example.com").id;
  const legacyMeta = JSON.stringify({ version: 1, cipher: "aes-256-gcm",
    salt: "a".repeat(22), nonce: "b".repeat(16),
    kdf: { name: "argon2id", memoryKiB: 65536, iterations: 3, parallelism: 1 } });
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) VALUES(?,?,?,?,?)")
    .run(userId, "ciphertext-legacy", legacyMeta, 3, 1700000000);
  let r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.status, 410);
  assert.equal((await r.json()).error, "sesi lama tidak terbaca, taut ulang");
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-baru-12345678", payload: JSON.stringify({ accounts: [] }) }, u.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "sesi lama, taut ulang");
  const row = env._db.prepare("SELECT ciphertext,metadata,blob_version FROM sync_blobs").get();
  assert.equal(row.ciphertext, "ciphertext-legacy");
  assert.equal(row.metadata, legacyMeta);
  assert.equal(row.blob_version, 3);
  // DELETE eksplisit lalu taut ulang jalan.
  r = await call(env, "DELETE", "/sync/session", null, u.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-baru-12345678", payload: JSON.stringify({ accounts: ["baru"] }) }, u.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 1);
});

test("sync v2: secret hilang/invalid 503 + config sync, validasi payload/linkId", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "syncsecret@example.com");
  const body = { linkId: "link-secret-123456", payload: JSON.stringify({ accounts: [1] }) };
  // Tanpa secret: config sync false, PUT 503, tidak ada blob tersimpan.
  let r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).sync, false);
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error, "sync belum tersedia");
  assert.equal(env._db.prepare("SELECT COUNT(*) c FROM sync_blobs").get().c, 0);
  // Secret invalid (bukan 32 byte): sama 503 + sync false.
  env.SYNC_ENCRYPTION_KEY = Buffer.alloc(16, 7).toString("base64");
  r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).sync, false);
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 503);
  // Secret valid: config sync true, PUT/GET jalan.
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  r = await call(env, "GET", "/auth/config");
  const cfg = await r.json();
  assert.equal(cfg.sync, true);
  assert.equal(cfg.checkout, true);
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 200);
  // Secret dicabut sesudah tersimpan: GET v2 503, bukan 500/plaintext.
  delete env.SYNC_ENCRYPTION_KEY;
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error, "sync belum tersedia");
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 503);
  // Validasi: linkId/payload buruk 400, payload raksasa 413.
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  for (const bad of [
    { linkId: "pendek", payload: "{\"accounts\":[]}" },
    { linkId: "ada spasi di sini!!", payload: "{\"accounts\":[]}" },
    { linkId: "link-valid-1234567", payload: "" },
    { linkId: "link-valid-1234567", payload: "bukan json" },
    { linkId: "link-valid-1234567", payload: "[1,2]" },
    { linkId: "link-valid-1234567", payload: 42 },
    { payload: "{\"accounts\":[]}" },
  ]) {
    r = await call(env, "PUT", "/sync/session", bad, u.auth);
    assert.equal(r.status, 400, JSON.stringify(bad).slice(0, 60));
  }
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-secret-123456",
      payload: JSON.stringify({ accounts: [], isi: "x".repeat(385 * 1024) }) }, u.auth);
  assert.equal(r.status, 413);
});

// UUID produk Lynk sebenarnya (dashboard Senshiner 1 Jan 2027):
// item webhook membawa uuid internal, bukan slug checkout URL.
const LYNK_UUID = {
  monthly: "6b361f5354ca4e802c7cef38-2147-9105702200-1798709075149",
  permanent: "6b361f9fa453caf579e386e8-3044-3035438701-1798709151486",
};
test("webhook uuid produk Lynk asli: monthly+permanent applied, uuid salah rejected_block", async () => {
  const env = makeEnv();
  env.LYNK_BLOCK_MONTHLY = LYNK_UUID.monthly;
  env.LYNK_BLOCK_PERMANENT = LYNK_UUID.permanent;
  env.LYNK_TEST_MIN_AMOUNT_IDR = "1";
  const send = async (orderId, plan, uuid, amount, msg) => {
    const payload = { event: "payment.received", message_id: msg,
      data: { message_data: { refId: `REF-${msg}`,
          totals: { grandTotal: amount, customerPay: amount },
          items: [{ uuid, utm_params: { utm_content: orderId } }] } } };
    const sig = await lynkSignature(amount, `REF-${msg}`, msg, "test-merchant-key");
    return call(env, "POST", "/webhooks/lynk", payload, { "x-lynk-signature": sig });
  };
  // Monthly uuid cocok, nominal tes Rp1.000 payload -> Premium aktif.
  const u1 = await makeUser(env, "uuid-bulanan@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, u1.auth);
  const { orderId: o1 } = await r.json();
  r = await send(o1, "monthly", "uuid-salah-total", 1000, "MSG-UUID-SALAH");
  assert.equal(r.status, 422);
  r = await call(env, "GET", "/premium/status", null, u1.auth);
  assert.equal((await r.json()).premium, false);
  r = await send(o1, "monthly", LYNK_UUID.monthly, 1000, "MSG-UUID-BULANAN");
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/premium/status", null, u1.auth);
  const st1 = await r.json();
  assert.equal(st1.premium, true);
  assert.equal(st1.plan, "monthly");
  // Permanent uuid cocok -> applied permanen; uuid monthly di order
  // permanen ditolak (block plan lain tidak diterima).
  const u2 = await makeUser(env, "uuid-permanen@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, u2.auth);
  const { orderId: o2 } = await r.json();
  r = await send(o2, "permanent", LYNK_UUID.monthly, 49000, "MSG-UUID-SILANG");
  assert.equal(r.status, 422);
  r = await send(o2, "permanent", LYNK_UUID.permanent, 49000, "MSG-UUID-PERMANEN");
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/premium/status", null, u2.auth);
  const st2 = await r.json();
  assert.equal(st2.premium, true);
  assert.equal(st2.plan, "permanent");
});

test("hardening sync: expectedVersion anti-rollback, legacy app lama tetap jalan", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "hard-versi@example.com");
  const link = "link-hard-versi-123";
  const p1 = JSON.stringify({ accounts: ["v1"] });
  const p2 = JSON.stringify({ accounts: ["v2"] });
  // Client baru: expectedVersion 0 taut pertama, 1 update.
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link, payload: p1, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("cache-control"), "no-store");
  let body = await r.json();
  assert.equal(body.blobVersion, 1);
  assert.equal(body.versionGuard, true);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link, payload: p2, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 2);
  // Replay payload lama dengan expectedVersion lama: 409, blob utuh.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link, payload: p1, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409);
  body = await r.json();
  assert.equal(body.error, "versi sesi berubah");
  assert.equal(body.blobVersion, 2);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.headers.get("cache-control"), "no-store");
  assert.equal((await r.json()).payload, p2);
  // If-Match header setara expectedVersion.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link, payload: p1 }, { ...u.auth, "if-match": '"2"' });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 3);
  // expectedVersion rusak: 400, bukan diam-diam legacy.
  for (const bad of [-1, 1.5, "2", true]) {
    r = await call(env, "PUT", "/sync/session",
      { linkId: link, payload: p2, expectedVersion: bad }, u.auth);
    assert.equal(r.status, 400, JSON.stringify(bad));
  }
  // Transisi app 0.8.27 tanpa expectedVersion: tetap jalan,
  // ditandai versionGuard false + audit legacy-no-version.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link, payload: p2 }, u.auth);
  assert.equal(r.status, 200);
  body = await r.json();
  assert.equal(body.blobVersion, 4);
  assert.equal(body.versionGuard, false);
  const audit = env._db.prepare(
    "SELECT detail FROM audit_log WHERE action='sync_put' ORDER BY id DESC LIMIT 1").get();
  assert.ok(audit.detail.includes("legacy-no-version"));
  // /me terautentikasi no-store.
  r = await call(env, "GET", "/me", null, u.auth);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("cache-control"), "no-store");
});

test("hardening sync: tombstone link lama, IDOR delete, user_id sisipan, token mati", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const a = await makeUser(env, "hard-a@example.com");
  const b = await makeUser(env, "hard-b@example.com");
  const aId = env._db.prepare("SELECT id FROM users WHERE email=?")
    .get("hard-a@example.com").id;
  const pA = JSON.stringify({ accounts: ["milik-a"] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: "link-milik-a-12345", payload: pA, expectedVersion: 0 }, a.auth);
  assert.equal(r.status, 200);
  // B DELETE (dengan user_id sisipan query+body) hanya menghapus
  // blob B sendiri yang kosong; blob A utuh.
  r = await call(env, "DELETE", `/sync/session?user_id=${aId}`,
    { user_id: aId }, b.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", `/sync/session?user_id=${aId}`, null, b.auth);
  assert.equal(r.status, 404);
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal((await r.json()).payload, pA);
  // B PUT dengan user_id sisipan A: tertulis ke akun B, bukan A.
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-milik-b-12345", payload: JSON.stringify({ accounts: ["b"] }),
      user_id: aId, expectedVersion: 0 }, b.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal((await r.json()).payload, pA);
  // Tanpa token / token sampah: 401 semua jalur sync + /me.
  for (const [m, path] of [["GET", "/sync/session"], ["PUT", "/sync/session"],
      ["DELETE", "/sync/session"], ["GET", "/me"], ["DELETE", "/account"]]) {
    r = await call(env, m, path, m === "PUT" ? { linkId: "link-x-1234567890", payload: "{\"accounts\":[]}" } : null);
    assert.equal(r.status, 401, `${m} ${path} tanpa token`);
    r = await call(env, m, path, m === "PUT" ? { linkId: "link-x-1234567890", payload: "{\"accounts\":[]}" } : null,
      { authorization: "Bearer token-sampah" });
    assert.equal(r.status, 401, `${m} ${path} token sampah`);
  }
  // Token kedaluwarsa dan revoked: 401.
  const c = await makeUser(env, "hard-c@example.com");
  env._db.prepare("UPDATE sessions SET expires_at=1 WHERE user_id=(SELECT id FROM users WHERE email=?)")
    .run("hard-c@example.com");
  r = await call(env, "GET", "/sync/session", null, c.auth);
  assert.equal(r.status, 401);
  const d = await makeUser(env, "hard-d@example.com");
  r = await call(env, "POST", "/auth/logout", null, d.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, d.auth);
  assert.equal(r.status, 401);
  // Tombstone: DELETE A lalu replay PUT linkId lama ditolak,
  // linkId baru taut ulang boleh.
  r = await call(env, "DELETE", "/sync/session", null, a.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-milik-a-12345", payload: pA, expectedVersion: 0 }, a.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "sesi sudah dihapus, taut ulang");
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 404);
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-baru-a-123456", payload: pA, expectedVersion: 0 }, a.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal((await r.json()).payload, pA);
});

test("hardening sync: metadata ditukar/versi diubah gagal, blob AAD lama termigrasi", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const a = await makeUser(env, "hard-meta-a@example.com");
  const b = await makeUser(env, "hard-meta-b@example.com");
  await call(env, "PUT", "/sync/session",
    { linkId: "link-meta-a-123456", payload: JSON.stringify({ accounts: ["a"] }),
      expectedVersion: 0 }, a.auth);
  await call(env, "PUT", "/sync/session",
    { linkId: "link-meta-b-123456", payload: JSON.stringify({ accounts: ["b"] }),
      expectedVersion: 0 }, b.auth);
  const rows = env._db.prepare(
    "SELECT user_id,metadata FROM sync_blobs ORDER BY metadata").all();
  assert.equal(rows.length, 2);
  // Tukar metadata antar baris: AAD user+link+versi tidak cocok.
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[1].metadata, rows[0].user_id);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[0].metadata, rows[1].user_id);
  let r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 410);
  r = await call(env, "GET", "/sync/session", null, b.auth);
  assert.equal(r.status, 410);
  // Kembalikan, lalu ubah blob_version saja: tetap gagal buka.
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[0].metadata, rows[0].user_id);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[1].metadata, rows[1].user_id);
  env._db.prepare("UPDATE sync_blobs SET blob_version=blob_version+1").run();
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 410);
  env._db.prepare("UPDATE sync_blobs SET blob_version=blob_version-1").run();
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 200);

  // Blob lama AAD user_id saja (metadata tanpa aad): terbaca,
  // PUT berikutnya termigrasi aad:2 tanpa menghanguskan sesi.
  const { encryptSyncPayload, parseSyncEncryptionKey } = await import("../src/core.js");
  const lama = await makeUser(env, "hard-lama@example.com");
  const lamaId = env._db.prepare("SELECT id FROM users WHERE email=?")
    .get("hard-lama@example.com").id;
  const payloadLama = JSON.stringify({ accounts: ["sesi-lama"] });
  const encLama = await encryptSyncPayload(
    parseSyncEncryptionKey(SYNC_SECRET), lamaId, payloadLama);
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) VALUES(?,?,?,?,?)")
    .run(lamaId, encLama.ciphertext, JSON.stringify(
      { v: 2, cipher: "aes-256-gcm", linkId: "link-lama-12345678", nonce: encLama.nonce }),
      5, 1700000000);
  r = await call(env, "GET", "/sync/session", null, lama.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).payload, payloadLama);
  r = await call(env, "PUT", "/sync/session",
    { linkId: "link-lama-12345678", payload: payloadLama, expectedVersion: 5 }, lama.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 6);
  const meta = JSON.parse(env._db.prepare(
    "SELECT metadata FROM sync_blobs WHERE user_id=?").get(lamaId).metadata);
  assert.equal(meta.aad, 2);
  r = await call(env, "GET", "/sync/session", null, lama.auth);
  assert.equal((await r.json()).payload, payloadLama);
});

test("hardening sync: rate limit PUT sebelum parse + DELETE sync", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "hard-rate@example.com");
  for (let i = 0; i < 60; i++) {
    const r = await call(env, "PUT", "/sync/session",
      { linkId: "link-rate-12345678", payload: JSON.stringify({ accounts: [], i }) }, u.auth);
    assert.equal(r.status, 200, `PUT ${i}`);
  }
  // Body rusak sesudah limit habis: 429 membuktikan rate limit
  // dinilai sebelum parse body.
  let r = await worker.fetch(new Request("https://backend.test/sync/session", {
    method: "PUT", headers: { "content-type": "application/json", ...u.auth },
    body: "{bukan json" }), env);
  assert.equal(r.status, 429);
  const v = await makeUser(env, "hard-rate2@example.com");
  for (let i = 0; i < 10; i++) {
    r = await call(env, "DELETE", "/sync/session", null, v.auth);
    assert.equal(r.status, 200, `DELETE ${i}`);
  }
  r = await call(env, "DELETE", "/sync/session", null, v.auth);
  assert.equal(r.status, 429);
});
