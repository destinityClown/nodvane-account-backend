// Tes pengerasan 0.8.56 (serang ulang 0.8.55): webhook duplicate
// konkuren, klaim semua cabang, kosong ketat, GET tombstone,
// auth_epoch, rate limit verify/reset, bucket global, ADMIN_TOKEN
// fail-closed, burst token email + alias, timing enumerasi,
// DELETE CAS, save kosong/legacy, entitlement anti-dobel.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  makeEnv, call, makeUser, lastTokenFor, sendWebhook, payOrder,
  SYNC_SECRET, link, worker, sentEmails,
} from "./harness.mjs";
import {
  maskEmail, normalizeEmailForRateLimit, syncPayloadCounts,
} from "../src/core.js";

const ADMIN = { "x-admin-token": "test-admin-token-0123456789abcdef" };
const hash = (s) => createHash("sha256").update(s).digest("hex");

// Tahan batch aktivasi webhook sampai N handler melewati cek
// awal, lalu commit berurutan: model konkurensi D1 produksi
// yang membuktikan duplicate menumpuk di 0.8.55.
function gateWebhookBatches(env, n) {
  const orig = env.DB.batch;
  let waiting = [];
  env.DB.batch = (stmts) => {
    if (!stmts.some((s) => s._sql.includes("fulfil_token")))
      return orig(stmts);
    return new Promise((resolve, reject) => {
      waiting.push(async () => {
        try { resolve(await orig(stmts)); } catch (e) { reject(e); }
      });
      if (waiting.length === n) {
        const w = waiting; waiting = [];
        (async () => { for (const f of w) await f(); })();
      }
    });
  };
  return () => { env.DB.batch = orig; };
}
const webhookPayload = (orderId, msg, ref) => ({
  event: "payment.received",
  data: { message_id: msg,
    message_data: { refId: ref,
      totals: { grandTotal: 9000, customerPay: 9000 },
      items: [{ uuid: "block-bulanan",
        utm_params: { utm_content: orderId } }] } },
});

test("0856 webhook duplicate konkuren: 1 bayar = 30 hari, idempoten", async () => {
  const env = makeEnv();
  const { auth, me } = await makeUser(env, "dup@example.com");
  let r = await call(env, "POST", "/premium/checkout",
    { plan: "monthly" }, auth);
  const { orderId } = await r.json();
  const ungate = gateWebhookBatches(env, 12);
  const replies = await Promise.all(Array.from({ length: 12 }, () =>
    sendWebhook(env, webhookPayload(orderId, "MSG-DUP-SAMA", "REF-DUP"))));
  ungate();
  const bodies = await Promise.all(replies.map((x) => x.json()));
  assert.ok(replies.every((x) => x.status === 200));
  assert.equal(bodies.filter((b) => !b.duplicate).length, 1);
  assert.equal(bodies.filter((b) => b.duplicate).length, 11);
  const ent = env._db.prepare(
    "SELECT * FROM entitlements WHERE user_id=?").get(me.accountId);
  const now = Math.floor(Date.now() / 1000);
  assert.ok(ent.premium_until > now + 29 * 86400 &&
    ent.premium_until < now + 31 * 86400, ent.premium_until);
  assert.equal(ent.version, 1);
  assert.equal(env._db.prepare(
    "SELECT result FROM payment_events WHERE message_id='MSG-DUP-SAMA'")
    .get().result, "applied");

  // Message_id beda, order+ref sama, konkuren: tetap sekali.
  const u2 = await makeUser(env, "dup2@example.com");
  r = await call(env, "POST", "/premium/checkout",
    { plan: "monthly" }, u2.auth);
  const order2 = (await r.json()).orderId;
  const ungate2 = gateWebhookBatches(env, 6);
  const replies2 = await Promise.all(Array.from({ length: 6 }, (_, i) =>
    sendWebhook(env, webhookPayload(order2, `MSG-DUP-${i}`, "REF-DUP-2"))));
  ungate2();
  assert.ok(replies2.every((x) => x.status === 200));
  const ent2 = env._db.prepare(
    "SELECT * FROM entitlements WHERE user_id=?").get(u2.me.accountId);
  assert.equal(ent2.version, 1);
  assert.ok(ent2.premium_until < now + 31 * 86400);
  const events = env._db.prepare(
    "SELECT result,COUNT(*) c FROM payment_events WHERE order_id=? " +
    "GROUP BY result").all(order2);
  assert.deepEqual(Object.fromEntries(events.map((e) => [e.result, e.c])),
    { applied: 1, duplicate: 5 });
});

test("0856 klaim semua cabang + mask-only + oracle seragam + save kosong", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const owner = await makeUser(env, "klaim-owner@example.com");
  const b = await makeUser(env, "klaim-b@example.com");
  const basis = JSON.stringify({ accounts: ["basis-owner"] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(201), payload: basis, expectedVersion: 0 }, owner.auth);
  assert.equal(r.status, 200);
  // Laundering dua langkah: B simpan kosong dulu, lalu PUT basis
  // owner dengan klaim di cabang UPDATE: ditolak seragam.
  const empty = JSON.stringify({ accounts: [], externalAgents: [],
    profile: {}, profileReset: true });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(202), payload: empty, expectedVersion: 0 }, b.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(202), payload: basis, expectedVersion: 1,
      claimOwnerEmail: "klaim-owner@example.com" }, b.auth);
  assert.equal(r.status, 409);
  const claimBody = await r.json();
  assert.deepEqual(claimBody,
    { error: "versi sesi berubah", blobVersion: 1 });
  // Konflik versi biasa: body persis sama (oracle tertutup).
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(202), payload: basis, expectedVersion: 99 }, b.auth);
  assert.equal(r.status, 409);
  assert.deepEqual(await r.json(), claimBody);
  r = await call(env, "GET", "/sync/session", null, b.auth);
  assert.deepEqual(JSON.parse((await r.json()).payload).accounts, []);
  // Stamp mask-only bermask sama persis: ditolak, tidak dicuci.
  const maskOnly = JSON.stringify({ accounts: ["x"],
    ownerEmailMasked: maskEmail("klaim-b@example.com") });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(202), payload: maskOnly, expectedVersion: 1 }, b.auth);
  assert.equal(r.status, 400);
  // Save kosong/profil-saja pemilik tidak memblokir klaim.
  const c = await makeUser(env, "klaim-c@example.com");
  const profileOnly = JSON.stringify({ accounts: [],
    profile: { name: "C" } });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(203), payload: profileOnly, expectedVersion: 0 }, c.auth);
  assert.equal(r.status, 200);
  assert.equal(env._db.prepare(
    "SELECT empty FROM sync_blobs WHERE user_id=?").get(c.me.accountId)
    .empty, 1);
  const d = await makeUser(env, "klaim-d@example.com");
  // Basis D sesi sendiri (bukan basis owner): sesi identik
  // milik owner tertangkap fingerprint walau klaim ke C lolos.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(204),
      payload: JSON.stringify({ accounts: ["basis-d-sendiri"] }),
      expectedVersion: 0, claimOwnerEmail: "klaim-c@example.com" }, d.auth);
  assert.equal(r.status, 200);
  // Legacy tak terbaca pemilik tetap memblokir (fail-closed:
  // isinya tidak bisa dibuktikan kosong).
  const legacy = await makeUser(env, "klaim-legacy@example.com");
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) " +
    "VALUES(?,?,?,?,?)").run(legacy.me.accountId, "cipher-legacy",
    JSON.stringify({ version: 1, cipher: "aes-256-gcm" }), 1, 1700000000);
  const e = await makeUser(env, "klaim-e@example.com");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(205), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "klaim-legacy@example.com" }, e.auth);
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "versi sesi berubah");
});

test("0856 kosong ketat: null/profil-saja wajib intent+reauth", async () => {
  assert.equal(syncPayloadCounts({ accounts: [null] }).empty, true);
  assert.equal(syncPayloadCounts({ accounts: [{}] }).empty, true);
  assert.equal(syncPayloadCounts({ accounts: [""] }).empty, true);
  assert.equal(syncPayloadCounts(
    { accounts: [], profile: { name: "X" } }).empty, true);
  assert.equal(syncPayloadCounts(
    { accounts: [{ uuid: "u1" }], profile: { name: "X" } }).empty, false);
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "ketat@example.com");
  const berisi = JSON.stringify({ accounts: [{ uuid: "u1" }, { uuid: "u2" }] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(210), payload: berisi, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  for (const bad of [
    { accounts: [null] }, { accounts: [{}] }, { accounts: [""] },
    { accounts: [], externalAgents: [null] },
  ]) {
    r = await call(env, "PUT", "/sync/session",
      { linkId: link(210), payload: JSON.stringify(bad),
        expectedVersion: 1 }, u.auth);
    assert.equal(r.status, 400, JSON.stringify(bad));
  }
  // Profil-saja menimpa berisi tanpa intent: 409.
  const profileOnly = JSON.stringify({ accounts: [],
    profile: { name: "Baru" } });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(210), payload: profileOnly, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409);
  // Dengan intent terbitan server (auth segar): boleh.
  r = await call(env, "POST", "/sync/session/empty-intent",
    { linkId: link(210), expectedVersion: 1,
      payloadHash: hash(profileOnly) }, u.auth);
  assert.equal(r.status, 200);
  const intent = (await r.json()).intentToken;
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(210), payload: profileOnly, expectedVersion: 1,
      emptyIntentToken: intent }, u.auth);
  assert.equal(r.status, 200);
});

test("0856 GET/intent nilai generasi+tombstone, DELETE CAS", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "tomb@example.com");
  const p = JSON.stringify({ accounts: ["tomb"] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(220), payload: p, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  // DELETE tanpa CAS / versi salah / link salah: ditolak, utuh.
  r = await call(env, "DELETE", "/sync/session", null, u.auth);
  assert.equal(r.status, 400);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(220), expectedVersion: 99 }, u.auth);
  assert.equal(r.status, 409);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(221), expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.status, 200);
  const saved = env._db.prepare(
    "SELECT * FROM sync_blobs WHERE user_id=?").get(u.me.accountId);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(220), expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 2);
  // Blob lama muncul lagi (restore parsial): GET/intent 404,
  // PUT link lama 409, tidak disajikan.
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at,empty) " +
    "VALUES(?,?,?,?,?,?)").run(saved.user_id, saved.ciphertext,
    saved.metadata, saved.blob_version, saved.updated_at, saved.empty);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.status, 404);
  assert.equal((await r.json()).blobVersion, 2);
  r = await call(env, "POST", "/sync/session/empty-intent",
    { linkId: link(220), expectedVersion: 2, payloadHash: hash(p) }, u.auth);
  assert.equal(r.status, 404);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(220), payload: p, expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 409);
  // DELETE CAS generasi kini membersihkan sisa restore.
  r = await call(env, "DELETE", "/sync/session",
    { expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).blobVersion, 3);
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM sync_blobs WHERE user_id=?")
    .get(u.me.accountId).c, 0);
  // DELETE ulang versi basi: 409; versi kini tanpa blob: 200.
  r = await call(env, "DELETE", "/sync/session",
    { expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 409);
  r = await call(env, "DELETE", "/sync/session",
    { expectedVersion: 3 }, u.auth);
  assert.equal(r.status, 200);
});

test("0856 auth_epoch: sesi login konkuren tidak selamat dari reset", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "epoch@example.com");
  await call(env, "POST", "/auth/request-reset",
    { email: "epoch@example.com" });
  const token = lastTokenFor("epoch@example.com");
  const [login, reset] = await Promise.all([
    call(env, "POST", "/auth/login",
      { email: "epoch@example.com", password: "password-uji-123" }),
    call(env, "POST", "/auth/reset",
      { token, password: "password-epoch-baru" }),
  ]);
  assert.equal(reset.status, 200);
  if (login.status === 200) {
    const me = await login.json();
    const r = await call(env, "GET", "/me", null,
      { authorization: `Bearer ${me.token}` });
    assert.equal(r.status, 401);
  } else assert.equal(login.status, 401);
  // Sesi epoch lama yang disisipkan langsung juga mati.
  const now = Math.floor(Date.now() / 1000);
  env._db.prepare(
    "INSERT INTO sessions(token_hash,user_id,created_at,expires_at,auth_at,last_seen_at,auth_epoch) " +
    "VALUES(?,?,?,?,?,?,0)").run(hash("token-epoch-lama"), u.me.accountId,
    now, now + 86400, now, now);
  let r = await call(env, "GET", "/me", null,
    { authorization: "Bearer token-epoch-lama" });
  assert.equal(r.status, 401);
  r = await call(env, "POST", "/auth/login",
    { email: "epoch@example.com", password: "password-epoch-baru" });
  assert.equal(r.status, 200);
});

test("0856 verify/reset rate limit sebelum hash", async () => {
  const env = makeEnv();
  for (let i = 0; i < 60; i++) {
    const r = await call(env, "POST", "/auth/verify-email",
      { token: "token-sampah-123456", password: "password-uji-123" },
      { "cf-connecting-ip": "198.51.100.50" });
    assert.equal(r.status, 400, i);
  }
  let r = await call(env, "POST", "/auth/verify-email",
    { token: "token-sampah-123456", password: "password-uji-123" },
    { "cf-connecting-ip": "198.51.100.50" });
  assert.equal(r.status, 429);
  for (let i = 0; i < 60; i++) {
    const rr = await call(env, "POST", "/auth/reset",
      { token: "token-sampah-123456", password: "password-uji-123" },
      { "cf-connecting-ip": "198.51.100.51" });
    assert.equal(rr.status, 400, i);
  }
  r = await call(env, "POST", "/auth/reset",
    { token: "token-sampah-123456", password: "password-uji-123" },
    { "cf-connecting-ip": "198.51.100.51" });
  assert.equal(r.status, 429);
});

test("0856 bucket global penuh tidak mengunci login/register/webhook", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "global@example.com");
  const w = Math.floor(Date.now() / 1000 / 3600) * 3600;
  for (const bucket of ["login-global", "register-global", "reset-global",
    "google-global", "webhook-global"]) {
    env._db.prepare(
      "INSERT INTO rate_limits(bucket,window_start,count) VALUES(?,?,999999) " +
      "ON CONFLICT(bucket,window_start) DO UPDATE SET count=999999")
      .run(hash(bucket).slice(0, 48), w);
  }
  let r = await call(env, "POST", "/auth/login",
    { email: "global@example.com", password: "password-uji-123" });
  assert.equal(r.status, 200);
  r = await call(env, "POST", "/auth/register",
    { email: "global-baru@example.com", password: "password-uji-123" });
  assert.equal(r.status, 202);
  r = await call(env, "POST", "/premium/checkout",
    { plan: "monthly" }, u.auth);
  const { orderId } = await r.json();
  r = await payOrder(env, orderId, "monthly", "MSG-GLOBAL");
  assert.equal(r.status, 200);
});

test("0856 ADMIN_TOKEN fail-closed: hilang/lemah 401 seragam, kuat jalan", async () => {
  const env = makeEnv();
  env.ADMIN_TOKEN = "pendek";
  // 0.8.57: hilang/lemah menjawab 401 yang sama dengan token
  // salah (oracle konfigurasi tertutup), tetap fail-closed.
  let r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "pendek" });
  assert.equal(r.status, 401);
  delete env.ADMIN_TOKEN;
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, ADMIN);
  assert.equal(r.status, 401);
  env.ADMIN_TOKEN = "test-admin-token-0123456789abcdef";
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "salah" });
  assert.equal(r.status, 401);
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, ADMIN);
  assert.equal(r.status, 404);
});

test("0856 burst token email: satu kode menang, alias satu inbox", async () => {
  assert.equal(normalizeEmailForRateLimit("A.B+promo@googlemail.com"),
    "ab@gmail.com");
  assert.equal(normalizeEmailForRateLimit("user+tag@example.com"),
    "user@example.com");
  const env = makeEnv();
  await makeUser(env, "burst@example.com");
  const before = sentEmails.filter((m) => m.to === "burst@example.com").length;
  const replies = await Promise.all(Array.from({ length: 10 }, (_, i) =>
    call(env, "POST", "/auth/request-reset",
      { email: "burst@example.com" },
      { "cf-connecting-ip": `198.51.100.${60 + i}` })));
  assert.ok(replies.every((x) => x.status === 202));
  assert.equal(
    sentEmails.filter((m) => m.to === "burst@example.com").length,
    before + 1);
  // Kode satu-satunya yang terkirim tetap sah (tidak dibatalkan).
  const r = await call(env, "POST", "/auth/reset",
    { token: lastTokenFor("burst@example.com"),
      password: "password-burst-baru" });
  assert.equal(r.status, 200);

  // Alias Gmail: bucket kirim per inbox, bukan per alamat persis.
  const env2 = makeEnv();
  const aliases = ["a.b@gmail.com", "ab+1@gmail.com", "ab+2@googlemail.com"];
  for (const a of aliases) await makeUser(env2, a);
  const sentBefore = sentEmails.filter((m) => aliases.includes(m.to)).length;
  for (const a of aliases)
    await call(env2, "POST", "/auth/request-reset", { email: a });
  // 3 email verifikasi + maks 2 reset = batas 5/inbox/jam.
  assert.equal(sentEmails.filter((m) => aliases.includes(m.to)).length,
    sentBefore + 2);
});

test("0856 enumerasi timing: register async, respons seragam", async () => {
  const env = makeEnv();
  await makeUser(env, "timing-lama@example.com");
  const origFetch = globalThis.fetch;
  let release;
  let calls = 0;
  globalThis.fetch = () => {
    calls++;
    return new Promise((resolve) => {
      release = () => resolve(new Response("{}", { status: 201 }));
    });
  };
  try {
    const waited = [];
    const ctx = { waitUntil: (p) => waited.push(p) };
    const t0 = Date.now();
    const rNew = await worker.fetch(new Request(
      "https://backend.test/auth/register", { method: "POST",
        headers: { "content-type": "application/json",
          "cf-connecting-ip": "203.0.113.10" },
        body: JSON.stringify({ email: "timing-baru@example.com",
          password: "password-uji-123" }) }), env, ctx);
    const elapsed = Date.now() - t0;
    assert.equal(rNew.status, 202);
    assert.ok(elapsed < 1500, `register menunggu email: ${elapsed}ms`);
    const rOld = await worker.fetch(new Request(
      "https://backend.test/auth/register", { method: "POST",
        headers: { "content-type": "application/json",
          "cf-connecting-ip": "203.0.113.10" },
        body: JSON.stringify({ email: "timing-lama@example.com",
          password: "password-uji-123" }) }), env, ctx);
    assert.equal(rOld.status, 202);
    assert.deepEqual(await rNew.json(), await rOld.json());
    assert.equal(calls, 1); // hanya akun baru yang benar-benar kirim
    release();
    await Promise.all(waited);
  } finally { globalThis.fetch = origFetch; }
});

test("0856 entitlement: ganti plan tutup pending lain, permanen tutup bulanan", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "ent@example.com");
  let r = await call(env, "POST", "/premium/checkout",
    { plan: "monthly" }, u.auth);
  const monthlyId = (await r.json()).orderId;
  r = await call(env, "POST", "/premium/checkout",
    { plan: "permanent" }, u.auth);
  const permId = (await r.json()).orderId;
  assert.equal(env._db.prepare(
    "SELECT status FROM orders WHERE id=?").get(monthlyId).status,
    "expired");
  r = await payOrder(env, monthlyId, "monthly", "MSG-ENT-1");
  assert.equal(r.status, 422);
  // Pending bulanan sisipan manual ikut ditutup aktivasi permanen.
  env._db.prepare(
    "INSERT INTO orders(id,user_id,plan,price_idr,status,created_at) " +
    "VALUES('order-manual',?,'monthly',9000,'pending',?)")
    .run(u.me.accountId, Math.floor(Date.now() / 1000));
  r = await payOrder(env, permId, "permanent", "MSG-ENT-2");
  assert.equal(r.status, 200);
  assert.equal(env._db.prepare(
    "SELECT status FROM orders WHERE id='order-manual'").get().status,
    "expired");
  const st = await (await call(env, "GET", "/premium/status",
    null, u.auth)).json();
  assert.equal(st.plan, "permanent");
});
