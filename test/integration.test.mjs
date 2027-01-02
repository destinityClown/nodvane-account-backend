import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  makeEnv, call, makeUser, lastTokenFor, sendWebhook, payOrder,
  checkoutPay, BLOCKS, PRICES, SYNC_SECRET, link, worker, sentEmails,
} from "./harness.mjs";
import { lynkSignatureV2 } from "../src/core.js";

const payloadOf = async (r) => JSON.parse((await r.json()).payload);

test("alur akun -> premium webhook v2 idempoten -> sync hapus", async () => {
  const env = makeEnv();
  let r = await call(env, "POST", "/auth/register",
    { email: "uji@example.com", password: "password-uji-123" });
  assert.equal(r.status, 202);
  assert.ok(!("devToken" in await r.clone().json()));
  r = await call(env, "POST", "/auth/login",
    { email: "uji@example.com", password: "password-uji-123" });
  assert.equal(r.status, 403); // belum verifikasi
  r = await call(env, "POST", "/auth/verify-email",
    { token: lastTokenFor("uji@example.com"), password: "password-uji-123" });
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
  assert.ok(checkoutUrl.startsWith("https://lynk.id/"));

  const payload = { event: "payment.received",
    data: { message_id: "MSG-UJI-1",
      message_data: { refId: "REF-UJI-1",
        totals: { grandTotal: 4600, customerPay: 9000 },
        items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } } };
  r = await sendWebhook(env, payload, { "x-lynk-signature-v2": "salah" });
  assert.equal(r.status, 401);
  // Signature v1 saja (tanpa header v2) ditolak: v1 mati.
  r = await worker.fetch(new Request("https://backend.test/webhooks/lynk", {
    method: "POST", headers: { "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.20", "x-lynk-signature": "a".repeat(64) },
    body: JSON.stringify(payload) }), env);
  assert.equal(r.status, 401);
  r = await sendWebhook(env, payload);
  assert.equal(r.status, 200);
  r = await sendWebhook(env, payload);
  assert.equal((await r.json()).duplicate, true);
  r = await call(env, "GET", "/premium/status", null, auth);
  const st = await r.json();
  assert.equal(st.premium, true);
  assert.equal(st.plan, "monthly");
  assert.ok(st.graceUntil <= st.premiumUntil);

  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const payloadSesi = JSON.stringify({ accounts: ["sesi-uji-utama"] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(1), payload: payloadSesi, expectedVersion: 0 }, auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 1);
  r = await call(env, "GET", "/sync/session", null, auth);
  const sesi = await r.json();
  // Server menstempel owner dari sesi ke payload tersimpan.
  const stored = JSON.parse(sesi.payload);
  assert.deepEqual(stored.accounts, ["sesi-uji-utama"]);
  assert.equal(stored.ownerAccountId, me.accountId);
  assert.equal(stored.ownerEmailMasked, "u**@example.com");
  assert.equal(sesi.linkId, link(1));
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(1), expectedVersion: 1 }, auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 2); // generasi monotonik
  r = await call(env, "GET", "/sync/session", null, auth);
  assert.equal(r.status, 404);
  const gone = await r.json();
  assert.ok(gone.deletedAt);
  assert.equal(gone.blobVersion, 2);

  // Refund manual mencabut Premium.
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId, reason: "refund uji" }, { "x-admin-token": "test-admin-token-0123456789abcdef" });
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
    { method: "POST", headers: { "cf-connecting-ip": "203.0.113.20", ...headers }, body }), env);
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
  const envNoSecret = makeEnv(); delete envNoSecret.LYNK_MERCHANT_KEY;
  r = await worker.fetch(new Request("https://backend.test/webhooks/lynk",
    { method: "POST", headers: { "cf-connecting-ip": "203.0.113.20" }, body: "" }), envNoSecret);
  assert.equal(r.status, 200);
  // Pembayaran field kurang 400 tanpa diag bocor di respons;
  // signature v2 salah 401.
  r = await call(env, "POST", "/webhooks/lynk", { event: "payment.received" });
  assert.equal(r.status, 400);
  assert.ok(!("diag" in await r.json()));
  r = await sendWebhook(env,
    { event: "payment.received", data: { message_id: "M",
      message_data: { refId: "R", totals: { grandTotal: 9000, customerPay: 9000 } } } },
    { "x-lynk-signature-v2": "salah" });
  assert.equal(r.status, 401);
});

test("diagnostik webhook: bentuk tercatat di audit, nilai tidak bocor", async () => {
  const env = makeEnv();
  const r = await call(env, "POST", "/webhooks/lynk",
    { event: "payment.received", customer: { email: "rahasia@example.com" },
      data: { message_data: { refId: "REF-RAHASIA" } } },
    { "x-lynk-signature-v2": "sig-rahasia" });
  assert.equal(r.status, 400);
  const text = JSON.stringify(await r.json());
  assert.ok(!text.includes("rahasia") && !text.includes("REF-RAHASIA"));
  const diag = env._db.prepare(
    "SELECT detail FROM audit_log WHERE action='lynk_webhook_diag'").get();
  assert.ok(diag.detail.includes("email:string(19)"));
  assert.ok(!diag.detail.includes("rahasia@example.com"));
  assert.ok(!diag.detail.includes("REF-RAHASIA"));
  assert.ok(!diag.detail.includes("sig-rahasia"));
});

test("webhook v2: stale/tamper ditolak, TEST tidak fulfil, customerPay wajib", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "v2@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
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
    { method: "POST", headers: { "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.20", ...headers }, body }), env);
  const staleTs = String(Number(ts) - 3600);
  r = await post(rawBody, { "x-lynk-timestamp": staleTs,
    "x-lynk-signature-v2": await lynkSignatureV2(staleTs, rawBody, "test-merchant-key") });
  assert.equal(r.status, 401);
  r = await post(rawBody.replace("9000", "9001"),
    { "x-lynk-timestamp": ts, "x-lynk-signature-v2": sigV2 });
  assert.equal(r.status, 401);
  r = await post(rawBody, { "x-lynk-timestamp": ts, "x-lynk-signature-v2": sigV2 });
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/premium/status", null, auth);
  assert.equal((await r.json()).premium, true);
  // Sample Test URL signed: 200 test, tidak fulfil.
  const testPayload = { event: "payment.received",
    data: { message_id: "MSG-TEST", message_title: "TEST Webhook POST",
      message_data: { refId: "REF-TEST", items: [],
        totals: { grandTotal: 59000, customerPay: 63400 } } } };
  r = await sendWebhook(env, testPayload);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).test, true);
  // Tanpa customerPay (grandTotal saja) ditolak walau signed v2.
  const u2 = await makeUser(env, "v2b@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, u2.auth);
  const o2 = (await r.json()).orderId;
  r = await sendWebhook(env, { event: "payment.received",
    data: { message_id: "MSG-V2-2",
      message_data: { refId: "REF-V2-2", totals: { grandTotal: 9000 },
        items: [{ uuid: "block-bulanan", utm_params: { utm_content: o2 } }] } } });
  assert.equal(r.status, 422);
  r = await call(env, "GET", "/premium/status", null, u2.auth);
  assert.equal((await r.json()).premium, false);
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
  assert.deepEqual(await r.json(), { google: false, googleClientId: null, email: true,
    checkoutMonthly: true, checkoutPermanent: true, checkout: true, sync: false });
  r = await worker.fetch(new Request("https://backend.test/auth/config", {
    headers: { origin: "https://jahat.example" },
  }), env);
  assert.equal(r.headers.get("access-control-allow-origin"), null);
});

test("register tanpa email terkonfigurasi tidak membuat akun terjebak", async () => {
  const env = makeEnv();
  delete env.BREVO_API_KEY; delete env.MAIL_FROM;
  const r = await call(env, "POST", "/auth/register",
    { email: "terjebak@example.com", password: "password-uji-123" });
  assert.equal(r.status, 501);
  const r2 = await call(env, "POST", "/auth/login",
    { email: "terjebak@example.com", password: "password-uji-123" });
  assert.equal(r2.status, 401);
});

test("pre-hijack: verifikasi menetapkan password pemilik mailbox", async () => {
  const env = makeEnv();
  // Penyerang mendaftar email korban dengan password penyerang.
  let r = await call(env, "POST", "/auth/register",
    { email: "korban@example.com", password: "password-penyerang-123" });
  assert.equal(r.status, 202);
  // Korban menerima kode di mailbox-nya, verifikasi + passwordnya.
  r = await call(env, "POST", "/auth/verify-email",
    { token: lastTokenFor("korban@example.com"), password: "password-korban-123" });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/auth/login",
    { email: "korban@example.com", password: "password-penyerang-123" });
  assert.equal(r.status, 401);
  r = await call(env, "POST", "/auth/login",
    { email: "korban@example.com", password: "password-korban-123" });
  assert.equal(r.status, 200);
  // Register ulang sesudah terverifikasi: jawaban sama, password utuh.
  r = await call(env, "POST", "/auth/register",
    { email: "korban@example.com", password: "password-penyerang-456" });
  assert.equal(r.status, 202);
  r = await call(env, "POST", "/auth/login",
    { email: "korban@example.com", password: "password-korban-123" });
  assert.equal(r.status, 200);
});

test("verifikasi tanpa password menghapus password awal register", async () => {
  const env = makeEnv();
  await call(env, "POST", "/auth/register",
    { email: "tanpapw@example.com", password: "password-awal-123" });
  let r = await call(env, "POST", "/auth/verify-email",
    { token: lastTokenFor("tanpapw@example.com") });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/auth/login",
    { email: "tanpapw@example.com", password: "password-awal-123" });
  assert.equal(r.status, 401);
  // Pemilik menetapkan lewat reset mailbox.
  const before = sentEmails.length;
  r = await call(env, "POST", "/auth/request-reset", { email: "tanpapw@example.com" });
  assert.equal(r.status, 202);
  assert.ok(sentEmails.length > before);
  r = await call(env, "POST", "/auth/reset",
    { token: lastTokenFor("tanpapw@example.com"), password: "password-baru-123" });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/auth/login",
    { email: "tanpapw@example.com", password: "password-baru-123" });
  assert.equal(r.status, 200);
});

test("config per-plan + googleClientId publik + host checkout allowlist", async () => {
  const env = makeEnv();
  delete env.LYNK_CHECKOUT_URL_PERMANENT;
  delete env.LYNK_BLOCK_PERMANENT;
  let r = await call(env, "GET", "/health");
  assert.equal(r.headers.get("cache-control"), "no-store");
  r = await call(env, "GET", "/auth/config");
  assert.deepEqual(await r.json(), { google: false, googleClientId: null, email: true,
    checkoutMonthly: true, checkoutPermanent: false, checkout: true, sync: false });
  env.GOOGLE_CLIENT_ID = "123-abc.apps.googleusercontent.com";
  r = await call(env, "GET", "/auth/config");
  const cfg = await r.json();
  assert.equal(cfg.google, true);
  assert.equal(cfg.googleClientId, "123-abc.apps.googleusercontent.com");
  const { auth } = await makeUser(env, "perplan@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, auth);
  assert.equal(r.status, 501);
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  assert.equal(r.status, 200);
  // Host bukan Lynk: plan tidak siap, checkout 501 bukan phishing.
  env.LYNK_CHECKOUT_URL_MONTHLY = "https://lynk.id.jahat.example/checkout";
  r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).checkoutMonthly, false);
  const u2 = await makeUser(env, "perplan2@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, u2.auth);
  assert.equal(r.status, 501);
  delete env.LYNK_MERCHANT_KEY;
  env.LYNK_CHECKOUT_URL_MONTHLY = "https://lynk.id/contoh/premium-bulanan";
  r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).checkout, false);
});

test("refund: hanya paid, idempoten, entitlement hitung ulang, CAS bersamaan", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "refund@example.com");
  const admin = { "x-admin-token": "test-admin-token-0123456789abcdef" };
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const pendingId = (await r.json()).orderId;
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: pendingId }, admin);
  assert.equal(r.status, 409);
  const o1 = await checkoutPay(env, auth, "monthly", "MSG-R1");
  const o2 = await checkoutPay(env, auth, "monthly", "MSG-R2");
  let st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  const now = Math.floor(Date.now() / 1000);
  assert.ok(st.premiumUntil > now + 59 * 86400, st.premiumUntil);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: o1, reason: "refund" }, admin);
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  assert.ok(st.premiumUntil > now + 29 * 86400 && st.premiumUntil < now + 31 * 86400);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: o1 }, admin);
  assert.equal((await r.json()).alreadyRefunded, true);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  // Dua refund bersamaan atas dua order paid: Premium mati, tidak
  // hidup lagi oleh tulisan basi.
  const o3 = await checkoutPay(env, auth, "monthly", "MSG-R3");
  const [ra, rb] = await Promise.all([
    call(env, "POST", "/admin/premium/revoke", { orderId: o2 }, admin),
    call(env, "POST", "/admin/premium/revoke", { orderId: o3 }, admin),
  ]);
  assert.equal(ra.status, 200);
  assert.equal(rb.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, false);
});

test("refund permanen jatuh kembali ke bulanan paid; permanen dobel diblokir", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "permanen@example.com");
  const admin = { "x-admin-token": "test-admin-token-0123456789abcdef" };
  await checkoutPay(env, auth, "monthly", "MSG-P1");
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
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, auth);
  assert.equal(r.status, 409);
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  assert.equal(r.status, 409);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId: perm1.orderId }, admin);
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, true);
  assert.equal(st.plan, "monthly");
});

test("admin rate limit: 60 percobaan mengunci IP", async () => {
  const env = makeEnv();
  for (let i = 0; i < 60; i++) {
    const r = await call(env, "POST", "/admin/premium/revoke",
      { orderId: "x" }, { "x-admin-token": "salah" });
    assert.equal(r.status, 401, i);
  }
  let r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "salah" });
  assert.equal(r.status, 429);
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "test-admin-token-0123456789abcdef" });
  assert.equal(r.status, 429);
  // IP lain tidak ikut terkunci.
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "test-admin-token-0123456789abcdef",
      "cf-connecting-ip": "198.51.100.7" });
  assert.equal(r.status, 404);
});

test("webhook fail-closed: block hilang/salah/alias generik + rejected diproses ulang", async () => {
  const env = makeEnv();
  const { auth } = await makeUser(env, "failclosed@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const { orderId } = await r.json();
  const send = (items, amount = 9000) => sendWebhook(env, {
    event: "payment.received",
    data: { message_id: "MSG-FC1",
      message_data: { refId: "REF-FC1",
        totals: { grandTotal: amount, customerPay: amount }, items } } });
  r = await send([{ utm_params: { utm_content: orderId } }]);
  assert.equal(r.status, 422);
  r = await send([{ uuid: "block-lain", utm_params: { utm_content: orderId } }]);
  assert.equal(r.status, 422);
  // Alias generik id/product_id tidak lagi diterima sebagai block.
  r = await send([{ id: "block-bulanan", product_id: "block-bulanan",
    utm_params: { utm_content: orderId } }]);
  assert.equal(r.status, 422);
  r = await send([{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }], 1000);
  assert.equal(r.status, 422);
  let st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, false);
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
  r = await sendWebhook(env, { event: "payment.expired",
    data: { message_id: "MSG-EXP1",
      message_data: { refId: "REF-EXP1",
        totals: { grandTotal: 9000, customerPay: 9000 },
        items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } } });
  assert.equal(r.status, 200);
  r = await payOrder(env, orderId, "monthly", "MSG-EXP2");
  assert.equal(r.status, 422);
  let st = await (await call(env, "GET", "/premium/status", null, a.auth)).json();
  assert.equal(st.premium, false);
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, a.auth);
  const old = (await r.json()).orderId;
  env._db.prepare("UPDATE orders SET created_at=created_at-? WHERE id=?")
    .run(8 * 86400, old);
  r = await payOrder(env, old, "monthly", "MSG-EXP3");
  assert.equal(r.status, 422);
  const b = await makeUser(env, "hapus@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, b.auth);
  const delOrder = (await r.json()).orderId;
  r = await call(env, "DELETE", "/account", null, b.auth);
  assert.equal(r.status, 200);
  r = await payOrder(env, delOrder, "monthly", "MSG-DEL1");
  assert.equal(r.status, 422);
  assert.equal(env._db.prepare("SELECT status FROM orders WHERE id=?")
    .get(delOrder).status, "pending");
  assert.equal(env._db.prepare("SELECT COUNT(*) c FROM entitlements").get().c, 0);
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
    { "x-admin-token": "test-admin-token-0123456789abcdef" });
  assert.equal(r.status, 200);
  body = await (await call(env, "GET", `/premium/orders/${orderId}`, null, a.auth)).json();
  assert.equal(body.status, "refunded");
  assert.equal(body.reason, "refunded");
});

test("batas body streaming + password maksimum", async () => {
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
    { method: "POST", headers: { "cf-connecting-ip": "203.0.113.20" },
      body: "z".repeat(300000) }), env);
  assert.equal(r.status, 413);
  // Tanpa content-length: cap tetap berlaku saat streaming.
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("x".repeat(40000)));
      controller.enqueue(new TextEncoder().encode("x".repeat(40000)));
      controller.close();
    },
  });
  r = await worker.fetch(new Request("https://backend.test/auth/login", {
    method: "POST", headers: { "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.10" },
    body: stream, duplex: "half" }), env);
  assert.equal(r.status, 413);
});

test("Resend menggantung: timeout, register tetap 202 queued seragam", async () => {
  const env = makeEnv();
  delete env.BREVO_API_KEY;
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
    assert.equal((await r.json()).emailDelivery, "queued");
    assert.ok(Date.now() - t0 < 3000);
  } finally { globalThis.fetch = origFetch; }
});

test("Brevo single-sender: config email true + kirim bentuk API benar", async () => {
  const env = makeEnv();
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
    const body = await r.json();
    assert.equal(body.emailDelivery, "queued");
    assert.ok(!("devToken" in body));
  } finally { globalThis.fetch = origFetch; }
  assert.equal(seen.url, "https://api.brevo.com/v3/smtp/email");
  assert.equal(seen.headers["api-key"], "test-brevo");
  assert.deepEqual(seen.body.sender, { name: "Nodvane", email: "pengirim@example.com" });
  assert.deepEqual(seen.body.to, [{ email: "brevo@example.com" }]);
  assert.match(seen.body.textContent, /Kode Nodvane:/);
});

test("env berbahaya lama diabaikan kode: dev token + harga tes tidak ada", async () => {
  const env = makeEnv();
  env.ALLOW_DEV_TOKENS = "1";
  env.LYNK_TEST_MIN_AMOUNT_IDR = "1";
  let r = await call(env, "POST", "/auth/register",
    { email: "flaglama@example.com", password: "password-uji-123" });
  assert.equal(r.status, 202);
  assert.ok(!("devToken" in await r.json()));
  const { auth } = await makeUser(env, "flaglama2@example.com");
  r = await call(env, "POST", "/auth/request-reset", { email: "flaglama2@example.com" });
  assert.equal(r.status, 202);
  assert.ok(!("devToken" in await r.json()));
  r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, auth);
  const { orderId } = await r.json();
  r = await sendWebhook(env, { event: "payment.received",
    data: { message_id: "MSG-FLAG1",
      message_data: { refId: "REF-FLAG1",
        totals: { grandTotal: 1, customerPay: 1 },
        items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } } });
  assert.equal(r.status, 422);
  const st = await (await call(env, "GET", "/premium/status", null, auth)).json();
  assert.equal(st.premium, false);
});

test("Google JWKS: rotasi kid refresh sekali, cooldown kid asing, replay ditolak", async () => {
  const env = makeEnv();
  env.GOOGLE_CLIENT_ID = "client-uji";
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const makeKey = async (kid) => {
    const pair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return { kid, pair, jwk: { ...jwk, kid, alg: "RS256", use: "sig" } };
  };
  const sign = async (key, email, extra = {}) => {
    const now = Math.floor(Date.now() / 1000);
    const head = b64({ alg: "RS256", kid: key.kid, typ: "JWT" });
    const payload = b64({ aud: "client-uji", iss: "https://accounts.google.com",
      exp: now + 3600, iat: now - 10, email, email_verified: true,
      sub: `sub-${email}`, ...extra });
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
    const tokenA = await sign(keyA, "ga@example.com");
    let r = await call(env, "POST", "/auth/google", { idToken: tokenA });
    assert.equal(r.status, 200);
    // Replay ID token yang sama: ditolak.
    r = await call(env, "POST", "/auth/google", { idToken: tokenA });
    assert.equal(r.status, 401);
    const fetchesAfterA = fetches;
    served = [keyB.jwk];
    r = await call(env, "POST", "/auth/google",
      { idToken: await sign(keyB, "gb@example.com") });
    assert.equal(r.status, 200);
    assert.equal(fetches, fetchesAfterA + 1);
    // Kid asing berikutnya dalam cooldown: 401 tanpa fetch JWKS lagi.
    const foreign = await sign({ ...keyB, kid: "kid-asing" }, "gc@example.com");
    r = await call(env, "POST", "/auth/google", { idToken: foreign });
    assert.equal(r.status, 401);
    assert.equal(fetches, fetchesAfterA + 1);
    // Payload null / nonce tidak cocok: 401 rapi, bukan 500.
    const nullPayload = `${b64({ alg: "RS256", kid: "kid-b" })}.${b64(null)}.x`;
    r = await call(env, "POST", "/auth/google", { idToken: nullPayload });
    assert.equal(r.status, 401);
    r = await call(env, "POST", "/auth/google",
      { idToken: await sign(keyB, "gd@example.com", { nonce: "nonce-1" }) });
    assert.equal(r.status, 401);
    r = await call(env, "POST", "/auth/google",
      { idToken: await sign(keyB, "gd@example.com", { nonce: "nonce-1" }),
        nonce: "nonce-1" });
    assert.equal(r.status, 200);
    // iat masa depan jauh ditolak.
    const now = Math.floor(Date.now() / 1000);
    r = await call(env, "POST", "/auth/google",
      { idToken: await sign(keyB, "ge@example.com", { iat: now + 7200 }) });
    assert.equal(r.status, 401);
  } finally { globalThis.fetch = origFetch; }
});

test("Google menaut akun belum terverifikasi: password awal dihapus", async () => {
  const env = makeEnv();
  env.GOOGLE_CLIENT_ID = "client-uji2";
  // Pre-hijack register email korban.
  await call(env, "POST", "/auth/register",
    { email: "ghijack@example.com", password: "password-penyerang-123" });
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(
    JSON.stringify({ keys: [{ ...jwk, kid: "kid-g", alg: "RS256", use: "sig" }] }),
    { headers: { "content-type": "application/json" } });
  try {
    const now = Math.floor(Date.now() / 1000);
    const head = b64({ alg: "RS256", kid: "kid-g", typ: "JWT" });
    const payload = b64({ aud: "client-uji2", iss: "accounts.google.com",
      exp: now + 600, iat: now - 5, email: "ghijack@example.com",
      email_verified: true, sub: "sub-ghijack" });
    const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey,
      new TextEncoder().encode(`${head}.${payload}`));
    const idToken = `${head}.${payload}.${Buffer.from(sig).toString("base64url")}`;
    const r = await call(env, "POST", "/auth/google", { idToken });
    assert.equal(r.status, 200);
  } finally { globalThis.fetch = origFetch; }
  const r = await call(env, "POST", "/auth/login",
    { email: "ghijack@example.com", password: "password-penyerang-123" });
  assert.equal(r.status, 401);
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
  env.LYNK_CHECKOUT_URL_MONTHLY = "bukan-url";
  r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).checkoutMonthly, false);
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
  r = await sendWebhook(env, { event: "payment.received",
    data: { message_id: "msg-kurang",
      message_data: { refId: "REF-kurang",
        totals: { grandTotal: 1000, customerPay: 1000 },
        items: [{ uuid: "block-bulanan", utm_params: { utm_content: orderId } }] } } });
  assert.equal(r.status, 422);
  r = await call(env, "GET", `/premium/orders/${orderId}`, null, auth);
  const order = await r.json();
  assert.equal(order.status, "pending");
  assert.equal(order.reason, "payment_rejected");
  env._db.prepare("UPDATE orders SET status='expired' WHERE id=?").run(orderId);
  r = await call(env, "POST", "/admin/premium/revoke", { orderId },
    { "x-admin-token": "test-admin-token-0123456789abcdef" });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).noEntitlement, true);
  r = await call(env, "GET", `/premium/orders/${orderId}`, null, auth);
  assert.equal((await r.json()).status, "refunded");
});

test("webhook uuid produk Lynk asli: monthly+permanent applied, uuid salah rejected", async () => {
  const env = makeEnv();
  const UUID = {
    monthly: "6b361f5354ca4e802c7cef38-2147-9105702200-1798709075149",
    permanent: "6b361f9fa453caf579e386e8-3044-3035438701-1798709151486",
  };
  env.LYNK_BLOCK_MONTHLY = UUID.monthly;
  env.LYNK_BLOCK_PERMANENT = UUID.permanent;
  const send = (orderId, uuid, amount, msg) => sendWebhook(env, {
    event: "payment.received",
    data: { message_id: msg,
      message_data: { refId: `REF-${msg}`,
        totals: { grandTotal: amount, customerPay: amount },
        items: [{ uuid, utm_params: { utm_content: orderId } }] } } });
  const u1 = await makeUser(env, "uuid-bulanan@example.com");
  let r = await call(env, "POST", "/premium/checkout", { plan: "monthly" }, u1.auth);
  const { orderId: o1 } = await r.json();
  r = await send(o1, "uuid-salah-total", 9000, "MSG-UUID-SALAH");
  assert.equal(r.status, 422);
  r = await send(o1, UUID.monthly, 9000, "MSG-UUID-BULANAN");
  assert.equal(r.status, 200);
  let st = await (await call(env, "GET", "/premium/status", null, u1.auth)).json();
  assert.equal(st.premium, true);
  assert.equal(st.plan, "monthly");
  const u2 = await makeUser(env, "uuid-permanen@example.com");
  r = await call(env, "POST", "/premium/checkout", { plan: "permanent" }, u2.auth);
  const { orderId: o2 } = await r.json();
  r = await send(o2, UUID.monthly, 49000, "MSG-UUID-SILANG");
  assert.equal(r.status, 422);
  r = await send(o2, UUID.permanent, 49000, "MSG-UUID-PERMANEN");
  assert.equal(r.status, 200);
  st = await (await call(env, "GET", "/premium/status", null, u2.auth)).json();
  assert.equal(st.plan, "permanent");
});

test("sync v2: taut pertama, update link sama, link beda 409 utuh, isolasi user", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u1 = await makeUser(env, "syncv2-1@example.com");
  const payloadA = JSON.stringify({ accounts: ["enam-akun"], token: "TOKEN-RAHASIA-A" });
  const payloadA2 = JSON.stringify({ accounts: ["enam-akun", "baru"] });
  const payloadB = JSON.stringify({ accounts: ["sepuluh-akun"] });
  let r = await call(env, "GET", "/sync/session", null, u1.auth);
  assert.equal(r.status, 404);
  assert.equal((await r.clone().json()).error, "belum ada sesi tersimpan");
  assert.equal((await r.json()).blobVersion, 0);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(10), payload: payloadA, expectedVersion: 0 }, u1.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 1);
  const rowA = env._db.prepare("SELECT ciphertext,metadata FROM sync_blobs").get();
  assert.ok(!rowA.ciphertext.includes("TOKEN-RAHASIA-A"));
  assert.ok(!rowA.metadata.includes("TOKEN-RAHASIA-A"));
  assert.deepEqual(Object.keys(JSON.parse(rowA.metadata)).sort(),
    ["aad", "accounts", "cipher", "empty", "externalAgents", "linkId", "nonce", "profile", "v"]);
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  let got = await r.json();
  assert.deepEqual(JSON.parse(got.payload).accounts, ["enam-akun"]);
  assert.equal(got.linkId, link(10));
  assert.equal(got.blobVersion, 1);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(10), payload: payloadA2, expectedVersion: 1 }, u1.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 2);
  // Link beda: 409, blob utuh.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(11), payload: payloadB, expectedVersion: 2 }, u1.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "sesi sudah tertaut");
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  got = await r.json();
  assert.deepEqual(JSON.parse(got.payload).accounts, ["enam-akun", "baru"]);
  assert.equal(got.blobVersion, 2);
  const auditText = JSON.stringify(env._db.prepare(
    "SELECT action,detail FROM audit_log").all());
  assert.ok(!auditText.includes("TOKEN-RAHASIA"));
  // User lain terisolasi.
  const u2 = await makeUser(env, "syncv2-2@example.com");
  r = await call(env, "GET", "/sync/session", null, u2.auth);
  assert.equal(r.status, 404);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(11), payload: payloadB, expectedVersion: 0 }, u2.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, u1.auth);
  assert.deepEqual(JSON.parse((await r.json()).payload).accounts, ["enam-akun", "baru"]);
  // DELETE membuka tautan; generasi tidak reset (2 -> hapus 3 -> PUT 4).
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(10), expectedVersion: 2 }, u1.auth);
  assert.equal((await r.json()).blobVersion, 3);
  // Payload beda dari milik u2: sesi identik milik akun lain
  // tertangkap fingerprint provenance (0.8.57).
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(11),
      payload: JSON.stringify({ accounts: ["sepuluh-akun-u1"] }),
      expectedVersion: 3 }, u1.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 4);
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
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(20), payload: JSON.stringify({ accounts: [] }), expectedVersion: 3 }, u.auth);
  assert.equal(r.status, 409);
  const row = env._db.prepare("SELECT ciphertext,metadata,blob_version FROM sync_blobs").get();
  assert.equal(row.ciphertext, "ciphertext-legacy");
  assert.equal(row.blob_version, 3);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(20), expectedVersion: 3 }, u.auth);
  assert.equal(r.status, 200);
  const gen = (await r.json()).blobVersion;
  assert.equal(gen, 4);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(20), payload: JSON.stringify({ accounts: ["baru"] }),
      expectedVersion: gen }, u.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 5);
});

test("sync v2: secret hilang/invalid 503 + validasi payload/linkId/versi", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "syncsecret@example.com");
  const body = { linkId: link(30), payload: JSON.stringify({ accounts: ["1"] }),
    expectedVersion: 0 };
  let r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).sync, false);
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 503);
  assert.equal(env._db.prepare("SELECT COUNT(*) c FROM sync_blobs").get().c, 0);
  env.SYNC_ENCRYPTION_KEY = Buffer.alloc(16, 7).toString("base64");
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 503);
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  r = await call(env, "GET", "/auth/config");
  assert.equal((await r.json()).sync, true);
  r = await call(env, "PUT", "/sync/session", body, u.auth);
  assert.equal(r.status, 200);
  delete env.SYNC_ENCRYPTION_KEY;
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.status, 503);
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  for (const bad of [
    { linkId: "pendek", payload: "{\"accounts\":[]}", expectedVersion: 1 },
    { linkId: "link-utama-123456", payload: "{\"accounts\":[]}", expectedVersion: 1 },
    { linkId: link(30), payload: "", expectedVersion: 1 },
    { linkId: link(30), payload: "bukan json", expectedVersion: 1 },
    { linkId: link(30), payload: "[1,2]", expectedVersion: 1 },
    { linkId: link(30), payload: 42, expectedVersion: 1 },
    { payload: "{\"accounts\":[]}", expectedVersion: 1 },
    { linkId: link(30), payload: "{\"accounts\":[]}" }, // tanpa expectedVersion
    { linkId: link(30), payload: "{\"accounts\":[]}", expectedVersion: "1" },
    { linkId: link(30), payload: "{\"accounts\":[]}", expectedVersion: -1 },
  ]) {
    r = await call(env, "PUT", "/sync/session", bad, u.auth);
    assert.equal(r.status, 400, JSON.stringify(bad).slice(0, 60));
  }
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(30), expectedVersion: 1,
      payload: JSON.stringify({ accounts: [], isi: "x".repeat(385 * 1024) }) }, u.auth);
  assert.equal(r.status, 413);
});

test("sync: expectedVersion wajib anti-rollback, If-Match setara", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "hard-versi@example.com");
  const p1 = JSON.stringify({ accounts: ["v1"] });
  const p2 = JSON.stringify({ accounts: ["v2"] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(40), payload: p1, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("cache-control"), "no-store");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(40), payload: p2, expectedVersion: 1 }, u.auth);
  assert.equal((await r.json()).blobVersion, 2);
  // Replay versi lama: 409 blob utuh. Tanpa versi: 400.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(40), payload: p1, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).blobVersion, 2);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(40), payload: p1 }, u.auth);
  assert.equal(r.status, 400);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.deepEqual((await payloadOf(r)).accounts, ["v2"]);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(40), payload: p1 }, { ...u.auth, "if-match": '"2"' });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 3);
  r = await call(env, "GET", "/me", null, u.auth);
  assert.equal(r.headers.get("cache-control"), "no-store");
});

test("sync: riwayat tombstone A-B-A + generasi monotonik + IDOR", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const a = await makeUser(env, "hard-a@example.com");
  const b = await makeUser(env, "hard-b@example.com");
  const aId = env._db.prepare("SELECT id FROM users WHERE email=?")
    .get("hard-a@example.com").id;
  const pA = JSON.stringify({ accounts: ["milik-a"] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(50), payload: pA, expectedVersion: 0 }, a.auth);
  assert.equal(r.status, 200);
  // B DELETE/GET/PUT dengan user_id sisipan hanya menyentuh B.
  r = await call(env, "DELETE", `/sync/session?user_id=${aId}`,
    { user_id: aId, expectedVersion: 0 }, b.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", `/sync/session?user_id=${aId}`, null, b.auth);
  assert.equal(r.status, 404);
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.deepEqual((await payloadOf(r)).accounts, ["milik-a"]);
  // Tanpa token / token sampah / kedaluwarsa / revoked: 401.
  for (const [m, path] of [["GET", "/sync/session"], ["PUT", "/sync/session"],
      ["DELETE", "/sync/session"], ["GET", "/me"], ["DELETE", "/account"]]) {
    const body = m === "PUT"
      ? { linkId: link(51), payload: "{\"accounts\":[]}", expectedVersion: 0 } : null;
    r = await call(env, m, path, body);
    assert.equal(r.status, 401, `${m} ${path} tanpa token`);
    r = await call(env, m, path, body, { authorization: "Bearer token-sampah" });
    assert.equal(r.status, 401, `${m} ${path} token sampah`);
  }
  const c = await makeUser(env, "hard-c@example.com");
  env._db.prepare("UPDATE sessions SET expires_at=1 WHERE user_id=(SELECT id FROM users WHERE email=?)")
    .run("hard-c@example.com");
  r = await call(env, "GET", "/sync/session", null, c.auth);
  assert.equal(r.status, 401);
  const d = await makeUser(env, "hard-d@example.com");
  await call(env, "POST", "/auth/logout", null, d.auth);
  r = await call(env, "GET", "/sync/session", null, d.auth);
  assert.equal(r.status, 401);
  // Hapus A (gen 1->2), taut B (3), hapus B (4): replay A maupun B
  // tetap ditolak riwayat, link baru C boleh.
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(50), expectedVersion: 1 }, a.auth);
  assert.equal((await r.json()).blobVersion, 2);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(50), payload: pA, expectedVersion: 2 }, a.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "sesi sudah dihapus, taut ulang");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(52), payload: pA, expectedVersion: 2 }, a.auth);
  assert.equal((await r.json()).blobVersion, 3);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(52), expectedVersion: 3 }, a.auth);
  assert.equal((await r.json()).blobVersion, 4);
  for (const old of [link(50), link(52)]) {
    r = await call(env, "PUT", "/sync/session",
      { linkId: old, payload: pA, expectedVersion: 4 }, a.auth);
    assert.equal(r.status, 409, old);
  }
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(53), payload: pA, expectedVersion: 4 }, a.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 5);
});

test("sync klaim basis: terikat PUT, mask ditolak, owner-check oracle mati", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const owner = await makeUser(env, "pemilik@example.com");
  const other = await makeUser(env, "lain@example.com");
  const fresh = await makeUser(env, "baru@example.com");
  const basis = JSON.stringify({ accounts: ["basis-lokal"] });
  // Endpoint oracle lama tidak ada lagi.
  let r = await call(env, "POST", "/sync/owner-check",
    { owner: "pemilik@example.com" }, other.auth);
  assert.equal(r.status, 404);
  // Pemilik belum punya save: email pertama menerima basis lokal.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(60), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "pemilik@example.com" }, fresh.auth);
  assert.equal(r.status, 200);
  // Sekarang save pemilik (fresh) ada: klaim atas emailnya oleh
  // akun lain ditolak atomik, akun lain tetap kosong.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(61), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "baru@example.com" }, other.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "versi sesi berubah");
  r = await call(env, "GET", "/sync/session", null, other.auth);
  assert.equal(r.status, 404);
  // Gmail lain tetap bisa menyimpan set kosongnya sendiri.
  const empty = JSON.stringify({ schemaVersion: 4, accounts: [],
    accountCookies: {}, externalAgents: [], profile: {}, profileReset: true });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(61), payload: empty, expectedVersion: 0 }, other.auth);
  assert.equal(r.status, 200);
  // Mask bukan identitas: ditolak, bukan dicocokkan longgar.
  const third = await makeUser(env, "ketiga@example.com");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(62), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "b***@example.com" }, third.auth);
  assert.equal(r.status, 400);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(62), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "bukan-email" }, third.auth);
  assert.equal(r.status, 400);
  // Save pemilik terhapus: klaim dilepas, email berikutnya menerima.
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(60), expectedVersion: 1 }, fresh.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(62), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "baru@example.com" }, third.auth);
  assert.equal(r.status, 200);
  assert.ok(owner.me.accountId);
});

test("sync kosong: intent server wajib, definisi kosong menyeluruh", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "kosong@example.com");
  const empty = JSON.stringify({ schemaVersion: 4, accounts: [],
    accountCookies: {}, externalAgents: [], profile: {}, profileReset: true });
  // Hanya externalAgents + profil berharga: tetap berisi.
  const berisi = JSON.stringify({ accounts: [],
    externalAgents: [{ id: "api-1" }], profile: { name: "Limes" } });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), payload: berisi, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  // explicitEmpty boolean klien tidak dipercaya.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), payload: empty, expectedVersion: 1, explicitEmpty: true }, u.auth);
  assert.equal(r.status, 409);
  // Intent untuk payload lain tidak sah untuk payload ini.
  const hash = (s) => createHash("sha256").update(s).digest("hex");
  r = await call(env, "POST", "/sync/session/empty-intent",
    { linkId: link(70), expectedVersion: 1, payloadHash: hash(empty + " ") }, u.auth);
  assert.equal(r.status, 200);
  const wrongIntent = (await r.json()).intentToken;
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), payload: empty, expectedVersion: 1,
      emptyIntentToken: wrongIntent }, u.auth);
  assert.equal(r.status, 409);
  // Intent persis: kosong diterima sekali; replay intent gagal
  // karena versi sudah bergerak.
  r = await call(env, "POST", "/sync/session/empty-intent",
    { linkId: link(70), expectedVersion: 1, payloadHash: hash(empty) }, u.auth);
  assert.equal(r.status, 200);
  const intent = (await r.json()).intentToken;
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), payload: empty, expectedVersion: 1,
      emptyIntentToken: intent }, u.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 2);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.deepEqual((await payloadOf(r)).accounts, []);
  // Kosong menimpa kosong tidak butuh intent.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), payload: empty, expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 200);
  // Stamp owner orang lain ditolak.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), expectedVersion: 3,
      payload: JSON.stringify({ accounts: ["x"], ownerAccountId: "orang-lain" }) }, u.auth);
  assert.equal(r.status, 400);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(70), expectedVersion: 3,
      payload: JSON.stringify({ accounts: ["x"], ownerEmailMasked: "x**@example.com" }) }, u.auth);
  assert.equal(r.status, 400);
});

test("sync metadata ditukar/diubah gagal, blob AAD lama termigrasi", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const a = await makeUser(env, "meta-a@example.com");
  const b = await makeUser(env, "meta-b@example.com");
  await call(env, "PUT", "/sync/session",
    { linkId: link(80), payload: JSON.stringify({ accounts: ["a"] }),
      expectedVersion: 0 }, a.auth);
  await call(env, "PUT", "/sync/session",
    { linkId: link(81), payload: JSON.stringify({ accounts: ["b"] }),
      expectedVersion: 0 }, b.auth);
  const rows = env._db.prepare(
    "SELECT user_id,metadata FROM sync_blobs ORDER BY metadata").all();
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[1].metadata, rows[0].user_id);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[0].metadata, rows[1].user_id);
  let r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 410);
  r = await call(env, "GET", "/sync/session", null, b.auth);
  assert.equal(r.status, 410);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[0].metadata, rows[0].user_id);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(rows[1].metadata, rows[1].user_id);
  // Ubah hitungan metadata saja (accounts 1->0, empty true):
  // AAD v3 membuat dekripsi gagal, PUT kosong tidak lolos.
  const aRow = env._db.prepare(
    "SELECT user_id,metadata FROM sync_blobs WHERE metadata LIKE ?")
    .get(`%${link(80)}%`);
  const meta = JSON.parse(aRow.metadata);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(JSON.stringify({ ...meta, accounts: 0, empty: true }), aRow.user_id);
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 410);
  const empty = JSON.stringify({ accounts: [], externalAgents: [], profile: {} });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(80), payload: empty, expectedVersion: 1 }, a.auth);
  assert.equal(r.status, 410);
  env._db.prepare("UPDATE sync_blobs SET metadata=? WHERE user_id=?")
    .run(aRow.metadata, aRow.user_id);
  env._db.prepare("UPDATE sync_blobs SET blob_version=blob_version+1").run();
  r = await call(env, "GET", "/sync/session", null, a.auth);
  // Versi bukan generasi kini: tidak disajikan (404 tombstone).
  assert.equal(r.status, 404);
  env._db.prepare("UPDATE sync_blobs SET blob_version=blob_version-1").run();
  r = await call(env, "GET", "/sync/session", null, a.auth);
  assert.equal(r.status, 200);

  // Blob lama AAD user_id saja: terbaca, PUT termigrasi aad:3.
  const { encryptSyncPayload, parseSyncEncryptionKey } = await import("../src/core.js");
  const lama = await makeUser(env, "meta-lama@example.com");
  const lamaId = env._db.prepare("SELECT id FROM users WHERE email=?")
    .get("meta-lama@example.com").id;
  const payloadLama = JSON.stringify({ accounts: ["sesi-lama"] });
  const encLama = await encryptSyncPayload(
    parseSyncEncryptionKey(SYNC_SECRET), lamaId, payloadLama);
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) VALUES(?,?,?,?,?)")
    .run(lamaId, encLama.ciphertext, JSON.stringify(
      { v: 2, cipher: "aes-256-gcm", linkId: link(82), nonce: encLama.nonce }),
      5, 1700000000);
  r = await call(env, "GET", "/sync/session", null, lama.auth);
  assert.equal(r.status, 200);
  assert.deepEqual((await payloadOf(r)).accounts, ["sesi-lama"]);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(82), payload: payloadLama, expectedVersion: 5 }, lama.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 6);
  const meta2 = JSON.parse(env._db.prepare(
    "SELECT metadata FROM sync_blobs WHERE user_id=?").get(lamaId).metadata);
  assert.equal(meta2.aad, 3);
});

test("sync race PUT vs DELETE: blob tidak hidup lagi", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "race@example.com");
  const p = JSON.stringify({ accounts: ["race"] });
  await call(env, "PUT", "/sync/session",
    { linkId: link(90), payload: p, expectedVersion: 0 }, u.auth);
  // PUT update dan DELETE CAS bersamaan: tepat satu menang.
  // DELETE basi (PUT menang duluan) ditolak 409, bukan menghapus
  // save terbaru; DELETE segar sesudahnya tetap bisa.
  const [put, del] = await Promise.all([
    call(env, "PUT", "/sync/session",
      { linkId: link(90), payload: p, expectedVersion: 1 }, u.auth),
    call(env, "DELETE", "/sync/session",
      { linkId: link(90), expectedVersion: 1 }, u.auth),
  ]);
  assert.ok([200, 409, 410].includes(put.status));
  assert.ok([200, 409].includes(del.status));
  assert.ok(!(put.status === 200 && del.status === 200));
  let r = await call(env, "GET", "/sync/session", null, u.auth);
  if (r.status === 200) {
    const live = await r.json();
    r = await call(env, "DELETE", "/sync/session",
      { linkId: link(90), expectedVersion: live.blobVersion }, u.auth);
    assert.equal(r.status, 200);
    r = await call(env, "GET", "/sync/session", null, u.auth);
  }
  assert.equal(r.status, 404);
  const gen = (await r.json()).blobVersion;
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(90), payload: p, expectedVersion: gen }, u.auth);
  assert.equal(r.status, 409);
});

test("reauth destruktif + idle timeout + reset mencabut sesi/identity", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "reauth@example.com");
  await call(env, "PUT", "/sync/session",
    { linkId: link(100), payload: JSON.stringify({ accounts: ["x"] }),
      expectedVersion: 0 }, u.auth);
  // Auth basi (>30 menit): DELETE sync/akun butuh password ulang.
  env._db.prepare("UPDATE sessions SET auth_at=auth_at-3600").run();
  let r = await call(env, "DELETE", "/sync/session", null, u.auth);
  assert.equal(r.status, 401);
  assert.equal((await r.json()).code, "reauth_required");
  r = await call(env, "DELETE", "/sync/session",
    { password: "salah-password" }, u.auth);
  assert.equal(r.status, 401);
  r = await call(env, "DELETE", "/sync/session",
    { password: "password-uji-123", linkId: link(100), expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 200);
  // Idle >14 hari: sesi mati walau belum kedaluwarsa absolut.
  const idle = await makeUser(env, "idle@example.com");
  env._db.prepare(
    "UPDATE sessions SET last_seen_at=last_seen_at-? WHERE user_id=(SELECT id FROM users WHERE email=?)")
    .run(15 * 86400, "idle@example.com");
  r = await call(env, "GET", "/me", null, idle.auth);
  assert.equal(r.status, 401);
  // Reset: sesi lama + identity Google dicabut.
  const reset = await makeUser(env, "reset@example.com");
  const resetId = env._db.prepare("SELECT id FROM users WHERE email=?")
    .get("reset@example.com").id;
  env._db.prepare(
    "INSERT INTO identities(provider,subject,user_id,created_at) VALUES('google','sub-reset',?,?)")
    .run(resetId, Math.floor(Date.now() / 1000));
  await call(env, "POST", "/auth/request-reset", { email: "reset@example.com" });
  r = await call(env, "POST", "/auth/reset",
    { token: lastTokenFor("reset@example.com"), password: "password-reset-123" });
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/me", null, reset.auth);
  assert.equal(r.status, 401);
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM identities WHERE user_id=?").get(resetId).c, 0);
});

test("konsumsi token atomik + token segar tidak dibatalkan request berulang", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "atomik@example.com");
  await call(env, "POST", "/auth/request-reset", { email: "atomik@example.com" });
  const token = lastTokenFor("atomik@example.com");
  // Request reset kedua segera: token pertama tetap hidup.
  const mailsBefore = sentEmails.filter((m) => m.to === "atomik@example.com").length;
  await call(env, "POST", "/auth/request-reset", { email: "atomik@example.com" });
  assert.equal(sentEmails.filter((m) => m.to === "atomik@example.com").length,
    mailsBefore);
  const [r1, r2] = await Promise.all([
    call(env, "POST", "/auth/reset", { token, password: "password-atomik-1" }),
    call(env, "POST", "/auth/reset", { token, password: "password-atomik-2" }),
  ]);
  assert.deepEqual([r1.status, r2.status].sort(), [200, 400]);
  assert.ok(u.me.accountId);
});

test("rate limit login per IP anti-lockout + enumerasi seragam", async () => {
  const env = makeEnv();
  await makeUser(env, "korban2@example.com");
  const attacker = { "cf-connecting-ip": "198.51.100.99" };
  for (let i = 0; i < 10; i++) {
    const r = await call(env, "POST", "/auth/login",
      { email: "korban2@example.com", password: "tebakan-salah" }, attacker);
    assert.equal(r.status, 401, i);
  }
  let r = await call(env, "POST", "/auth/login",
    { email: "korban2@example.com", password: "tebakan-salah" }, attacker);
  assert.equal(r.status, 429);
  // Korban dari IP sendiri tidak terkunci.
  r = await call(env, "POST", "/auth/login",
    { email: "korban2@example.com", password: "password-uji-123" });
  assert.equal(r.status, 200);
  // Email tak dikenal vs password salah: status + body sama.
  const unknown = await call(env, "POST", "/auth/login",
    { email: "tidakada@example.com", password: "password-uji-123" });
  const wrong = await call(env, "POST", "/auth/login",
    { email: "korban2@example.com", password: "password-salah-123" });
  assert.equal(unknown.status, wrong.status);
  assert.deepEqual(await unknown.json(), await wrong.json());
  // Bucket rate-limit tidak menyimpan email plaintext.
  const buckets = JSON.stringify(env._db.prepare(
    "SELECT bucket FROM rate_limits").all());
  assert.ok(!buckets.includes("korban2"));
  // Reset email tak dikenal: 202 sama, tanpa email terkirim.
  const before = sentEmails.length;
  r = await call(env, "POST", "/auth/request-reset",
    { email: "tidakada@example.com" });
  assert.equal(r.status, 202);
  assert.equal(sentEmails.length, before);
});

test("rate limit PUT sebelum parse + DELETE sync", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "rate@example.com");
  for (let i = 0; i < 60; i++) {
    const r = await call(env, "PUT", "/sync/session",
      { linkId: link(110), payload: JSON.stringify({ accounts: [], i }),
        expectedVersion: i }, u.auth);
    assert.equal(r.status, 200, `PUT ${i}`);
  }
  let r = await worker.fetch(new Request("https://backend.test/sync/session", {
    method: "PUT", headers: { "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.10", ...u.auth },
    body: "{bukan json" }), env);
  assert.equal(r.status, 429);
  const v = await makeUser(env, "rate2@example.com");
  for (let i = 0; i < 10; i++) {
    r = await call(env, "DELETE", "/sync/session",
      { expectedVersion: i }, v.auth);
    assert.equal(r.status, 200, `DELETE ${i}`);
  }
  r = await call(env, "DELETE", "/sync/session",
    { expectedVersion: 10 }, v.auth);
  assert.equal(r.status, 429);
});

test("retensi terjadwal membersihkan data kedaluwarsa saja", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "retensi@example.com");
  const now = Math.floor(Date.now() / 1000);
  env._db.prepare(
    "INSERT INTO rate_limits(bucket,window_start,count) VALUES('lama',?,1)")
    .run(now - 3 * 86400);
  env._db.prepare(
    "INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(NULL,'lynk_webhook_diag','x',?)")
    .run(now - 31 * 86400);
  env._db.prepare(
    "INSERT INTO payment_events(message_id,order_id,event,result,received_at) VALUES('lama',NULL,'payment.received','applied',?)")
    .run(now - 401 * 86400);
  env._db.prepare(
    "INSERT INTO google_token_replays(token_hash,expires_at) VALUES('lama',?)")
    .run(now - 10);
  let waited = null;
  await worker.scheduled({}, env, { waitUntil: (p) => { waited = p; } });
  await waited;
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM rate_limits WHERE bucket='lama'").get().c, 0);
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM audit_log WHERE action='lynk_webhook_diag'").get().c, 0);
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM payment_events WHERE message_id='lama'").get().c, 0);
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM google_token_replays").get().c, 0);
  // Data hidup utuh.
  const r = await call(env, "GET", "/me", null, u.auth);
  assert.equal(r.status, 200);
});
