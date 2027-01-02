// Tes regresi 0.8.57 (serang ulang 0.8.56, lane backend):
// race refund vs webhook, klaim alias + fingerprint strip,
// junk rekursif + PUT menyusut re-auth, tombstone beda-link +
// recovery, bucket login lockout, destruktif in-flight reset,
// ADMIN_TOKEN entropi/oracle, oracle klaim, rate IPv6 /64,
// entitlement stamp server, re-auth Google.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  makeEnv, call, makeUser, checkoutPay, SYNC_SECRET, link,
} from "./harness.mjs";
import {
  meaningfulDeep, syncPayloadCounts, validateSyncPayload,
  adminTokenStrong, normalizeIpForRateLimit,
} from "../src/core.js";

const ADMIN = { "x-admin-token": "test-admin-token-0123456789abcdef" };
const hash = (s) => createHash("sha256").update(s).digest("hex");
const nowSec = () => Math.floor(Date.now() / 1000);
const ageAuth = (env, userId) => env._db.prepare(
  "UPDATE sessions SET auth_at=? WHERE user_id=?")
  .run(nowSec() - 3600, userId);

test("0857 race refund vs webhook sah: Premium pembayaran baru tidak hilang", async () => {
  const env = makeEnv();
  const u = await makeUser(env, "refund-race@example.com");
  const orderA = await checkoutPay(env, u.auth, "monthly", "MSG-RR-A");
  let r = await call(env, "POST", "/premium/checkout",
    { plan: "monthly" }, u.auth);
  const orderB = (await r.json()).orderId;
  // Webhook B mendarat persis sesudah refund membaca daftar
  // order paid (hasil tangkapan lama dikembalikan), sebelum
  // CAS entitlement refund. Urutan baca lama: CAS sukses
  // menulis revoked tanpa B. Baru: version berubah, retry.
  const origPrepare = env.DB.prepare;
  let injected = false;
  env.DB.prepare = (sql) => {
    const stmt = origPrepare(sql);
    if (!sql.includes("FROM orders WHERE user_id=? AND status='paid'"))
      return stmt;
    return { bind: (...p) => ({
      all: async () => {
        const captured = await stmt.bind(...p).all();
        if (!injected) {
          injected = true;
          env._db.prepare(
            "UPDATE orders SET status='paid',paid_at=? WHERE id=?")
            .run(nowSec(), orderB);
          env._db.prepare(
            "UPDATE entitlements SET premium_until=premium_until+2592000," +
            "version=version+1 WHERE user_id=?").run(u.me.accountId);
        }
        return captured;
      },
    }) };
  };
  try {
    r = await call(env, "POST", "/admin/premium/revoke",
      { orderId: orderA }, ADMIN);
  } finally { env.DB.prepare = origPrepare; }
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.equal(body.premium, true);
  assert.ok(body.premiumUntil > nowSec() + 29 * 86400 &&
    body.premiumUntil < nowSec() + 31 * 86400, body.premiumUntil);
  assert.equal(env._db.prepare(
    "SELECT status FROM orders WHERE id=?").get(orderA).status, "refunded");
  assert.equal(env._db.prepare(
    "SELECT status FROM orders WHERE id=?").get(orderB).status, "paid");
});

test("0857 klaim alias + strip stamp fingerprint + oracle kosong + pewarisan", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const owner = await makeUser(env, "pemilik.basis@gmail.com");
  const basis = JSON.stringify(
    { accounts: [{ uuid: "uuid-sesi-owner-1", token: "rahasia" }] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(301), payload: basis, expectedVersion: 0 }, owner.auth);
  assert.equal(r.status, 200);
  const b = await makeUser(env, "penyerang-b@example.com");
  // Strip stamp + tanpa klaim: fingerprint tetap menangkap.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(302), payload: basis, expectedVersion: 0 }, b.auth);
  assert.equal(r.status, 409);
  assert.deepEqual(await r.json(),
    { error: "versi sesi berubah", blobVersion: 0 });
  // Klaim dengan alias inbox pemilik: tetap terblokir.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(302), payload: basis, expectedVersion: 0,
      claimOwnerEmail: "pemilikbasis+tag@googlemail.com" }, b.auth);
  assert.equal(r.status, 409);
  // Klaim payload kosong diabaikan (bukan oracle save pemilik).
  const empty = JSON.stringify({ accounts: [], externalAgents: [] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(302), payload: empty, expectedVersion: 0,
      claimOwnerEmail: "pemilik.basis@gmail.com" }, b.auth);
  assert.equal(r.status, 200);
  // Cabang UPDATE pun tertangkap fingerprint.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(302), payload: basis, expectedVersion: 1 }, b.auth);
  assert.equal(r.status, 409);
  // Pemilik unlink: fingerprint bersih, pewarisan sah jalan.
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(301), expectedVersion: 1 }, owner.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(302), payload: basis, expectedVersion: 1,
      claimOwnerEmail: "pemilikbasis@gmail.com" }, b.auth);
  assert.equal(r.status, 200);
});

test("0857 junk rekursif kosong + PUT menyusut wajib re-auth", async () => {
  assert.equal(meaningfulDeep({ a: { b: {} } }), false);
  assert.equal(meaningfulDeep([[], [" "], 0, false]), false);
  assert.equal(meaningfulDeep({ a: [{ b: "x" }] }), true);
  assert.equal(syncPayloadCounts(
    { accounts: [{ junk: { x: {} } }] }).empty, true);
  assert.equal(syncPayloadCounts(
    { accounts: [], foo: { bar: {} } }).empty, true);
  assert.ok(validateSyncPayload(
    JSON.stringify({ accounts: [{ junk: { x: {} } }] })));
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "junk@example.com");
  const dua = JSON.stringify({ accounts: [
    { uuid: "uuid-junk-1" }, { uuid: "uuid-junk-2" }] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(310), payload: dua, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  // Junk bersarang tidak menimpa save berisi.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(310),
      payload: JSON.stringify({ accounts: [{ junk: { x: {} } }] }),
      expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 400);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(310),
      payload: JSON.stringify({ accounts: [], foo: { bar: {} } }),
      expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409); // kosong ketat: wajib intent
  // Menyusut 2 -> 1 dengan auth basi (token curian): re-auth.
  ageAuth(env, u.me.accountId);
  const satu = JSON.stringify({ accounts: [{ uuid: "uuid-junk-1" }] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(310), payload: satu, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 401);
  assert.equal((await r.json()).code, "reauth_required");
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(JSON.parse((await r.json()).payload).accounts.length, 2);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(310), payload: satu, expectedVersion: 1,
      password: "password-uji-123" }, u.auth);
  assert.equal(r.status, 200);
});

test("0857 tombstone beda-link + recovery rusak/legacy jalur server", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  // Blob mati beda-link: PUT link baru langsung mengganti.
  const u = await makeUser(env, "tomb-beda@example.com");
  const pA = JSON.stringify({ accounts: [{ uuid: "uuid-tomb-a" }] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(320), payload: pA, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  const saved = env._db.prepare(
    "SELECT * FROM sync_blobs WHERE user_id=?").get(u.me.accountId);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(320), expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 200);
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at,empty) " +
    "VALUES(?,?,?,?,?,?)").run(saved.user_id, saved.ciphertext,
    saved.metadata, saved.blob_version, saved.updated_at, saved.empty);
  const pB = JSON.stringify({ accounts: [{ uuid: "uuid-tomb-b" }] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(321), payload: pB, expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal((await r.json()).linkId, link(321));
  // DELETE blob mati dengan linkId beda: tidak macet.
  const v = await makeUser(env, "tomb-del@example.com");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(322), payload: pA.replace("tomb-a", "tomb-v"),
      expectedVersion: 0 }, v.auth);
  assert.equal(r.status, 200);
  const savedV = env._db.prepare(
    "SELECT * FROM sync_blobs WHERE user_id=?").get(v.me.accountId);
  await call(env, "DELETE", "/sync/session",
    { linkId: link(322), expectedVersion: 1 }, v.auth);
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at,empty) " +
    "VALUES(?,?,?,?,?,?)").run(savedV.user_id, savedV.ciphertext,
    savedV.metadata, savedV.blob_version, savedV.updated_at, savedV.empty);
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(323), expectedVersion: 2 }, v.auth);
  assert.equal(r.status, 200);
  // Blob rusak: GET 410 membawa linkId; recovery flag+re-auth.
  const w = await makeUser(env, "rusak@example.com");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(324),
      payload: JSON.stringify({ accounts: [{ uuid: "uuid-rusak-w" }] }),
      expectedVersion: 0 }, w.auth);
  assert.equal(r.status, 200);
  env._db.prepare(
    "UPDATE sync_blobs SET ciphertext='AAAA' WHERE user_id=?")
    .run(w.me.accountId);
  r = await call(env, "GET", "/sync/session", null, w.auth);
  assert.equal(r.status, 410);
  assert.equal((await r.json()).linkId, link(324));
  ageAuth(env, w.me.accountId);
  const pW = JSON.stringify({ accounts: [{ uuid: "uuid-rusak-baru" }] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(325), payload: pW, expectedVersion: 1,
      recoveryReplace: true }, w.auth);
  assert.equal(r.status, 409); // tanpa re-auth tetap tertaut
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(325), payload: pW, expectedVersion: 1,
      recoveryReplace: true, password: "password-uji-123" }, w.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, w.auth);
  assert.equal((await r.json()).linkId, link(325));
  // Legacy: recovery flag+password mengganti, tanpa flag 409.
  const x = await makeUser(env, "legacy-rec@example.com");
  env._db.prepare(
    "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) " +
    "VALUES(?,?,?,?,?)").run(x.me.accountId, "cipher-legacy",
    JSON.stringify({ version: 1, linkId: link(326) }), 0, nowSec());
  const pX = JSON.stringify({ accounts: [{ uuid: "uuid-legacy-x" }] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(327), payload: pX, expectedVersion: 0 }, x.auth);
  assert.equal(r.status, 409);
  ageAuth(env, x.me.accountId);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(327), payload: pX, expectedVersion: 0,
      recoveryReplace: true, password: "password-uji-123" }, x.auth);
  assert.equal(r.status, 200);
});

test("0857 bucket login-email penuh tidak mengunci korban", async () => {
  const env = makeEnv();
  await makeUser(env, "korban-bucket@example.com");
  const w = Math.floor(nowSec() / 3600) * 3600;
  env._db.prepare(
    "INSERT INTO rate_limits(bucket,window_start,count) VALUES(?,?,999999) " +
    "ON CONFLICT(bucket,window_start) DO UPDATE SET count=999999")
    .run(hash("login-email:korban-bucket@example.com").slice(0, 48), w);
  const r = await call(env, "POST", "/auth/login",
    { email: "korban-bucket@example.com", password: "password-uji-123" });
  assert.equal(r.status, 200);
});

test("0857 destruktif in-flight reset tidak selamat (PUT + hapus akun)", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "inflight@example.com");
  const p1 = JSON.stringify({ accounts: [{ uuid: "uuid-inflight-1" }] });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(330), payload: p1, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  const simulateReset = () => {
    env._db.prepare(
      "UPDATE users SET auth_epoch=auth_epoch+1 WHERE id=?")
      .run(u.me.accountId);
    env._db.prepare(
      "UPDATE sessions SET revoked_at=? WHERE user_id=?")
      .run(nowSec(), u.me.accountId);
  };
  const origBatch = env.DB.batch;
  let armed = true;
  env.DB.batch = async (stmts) => {
    if (armed && stmts.some((s) =>
      s._sql.includes("UPDATE sync_blobs SET ciphertext"))) {
      armed = false;
      simulateReset();
    }
    return origBatch(stmts);
  };
  try {
    r = await call(env, "PUT", "/sync/session",
      { linkId: link(330),
        payload: JSON.stringify({ accounts: [{ uuid: "uuid-inflight-2" }] }),
        expectedVersion: 1 }, u.auth);
  } finally { env.DB.batch = origBatch; }
  assert.equal(r.status, 409);
  // Login ulang: save lama utuh, akun utuh.
  r = await call(env, "POST", "/auth/login",
    { email: "inflight@example.com", password: "password-uji-123" });
  assert.equal(r.status, 200);
  const auth2 = { authorization: `Bearer ${(await r.json()).token}` };
  r = await call(env, "GET", "/sync/session", null, auth2);
  assert.equal(JSON.parse((await r.json()).payload).accounts[0].uuid,
    "uuid-inflight-1");
  // Hapus akun in-flight: reset mendarat sebelum batch.
  armed = true;
  env.DB.batch = async (stmts) => {
    if (armed && stmts.some((s) =>
      s._sql.includes("DELETE FROM sync_blobs"))) {
      armed = false;
      simulateReset();
    }
    return origBatch(stmts);
  };
  try {
    r = await call(env, "DELETE", "/account", null, auth2);
  } finally { env.DB.batch = origBatch; }
  assert.equal(r.status, 401);
  assert.equal(env._db.prepare(
    "SELECT deleted_at FROM users WHERE id=?").get(u.me.accountId)
    .deleted_at, null);
  assert.equal(env._db.prepare(
    "SELECT COUNT(*) c FROM sync_blobs WHERE user_id=?")
    .get(u.me.accountId).c, 1);
});

test("0857 ADMIN_TOKEN entropi + oracle konfigurasi seragam", async () => {
  assert.equal(adminTokenStrong("a".repeat(32)), false);
  assert.equal(adminTokenStrong("abcd1234".repeat(4)), false);
  assert.equal(adminTokenStrong("0123456789abcdef".repeat(2)), false);
  assert.equal(adminTokenStrong("test-admin-token-0123456789abcdef"), true);
  const env = makeEnv();
  env.ADMIN_TOKEN = "a".repeat(32);
  let r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "a".repeat(32) });
  assert.equal(r.status, 401);
  const weakBody = await r.json();
  env.ADMIN_TOKEN = "test-admin-token-0123456789abcdef";
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" }, { "x-admin-token": "salah" });
  assert.equal(r.status, 401);
  assert.deepEqual(await r.json(), weakBody);
});

test("0857 oracle klaim: bucket per target membatasi probing", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const owner = await makeUser(env, "target-klaim@example.com");
  await call(env, "PUT", "/sync/session",
    { linkId: link(340),
      payload: JSON.stringify({ accounts: [{ uuid: "uuid-target-1" }] }),
      expectedVersion: 0 }, owner.auth);
  const w = Math.floor(nowSec() / 3600) * 3600;
  env._db.prepare(
    "INSERT INTO rate_limits(bucket,window_start,count) VALUES(?,?,30) " +
    "ON CONFLICT(bucket,window_start) DO UPDATE SET count=30")
    .run(hash("sync-claim-target:target-klaim@example.com").slice(0, 48), w);
  const b = await makeUser(env, "prober@example.com");
  const r = await call(env, "PUT", "/sync/session",
    { linkId: link(341),
      payload: JSON.stringify({ accounts: [{ uuid: "uuid-prober-1" }] }),
      expectedVersion: 0, claimOwnerEmail: "target-klaim@example.com" },
    b.auth);
  assert.equal(r.status, 429);
});

test("0857 rate IPv6 per /64: rotasi alamat tidak mengalahkan bucket", async () => {
  assert.equal(normalizeIpForRateLimit("2001:db8:1:2:3:4:5:6"),
    "2001:db8:1:2::/64");
  assert.equal(normalizeIpForRateLimit("2001:0db8:0001:0002::ffff"),
    "2001:db8:1:2::/64");
  assert.equal(normalizeIpForRateLimit("::ffff:203.0.113.9"),
    "203.0.113.9");
  assert.equal(normalizeIpForRateLimit("bukan-ip"), "unknown");
  const env = makeEnv();
  for (let i = 1; i <= 60; i++) {
    const r = await call(env, "POST", "/admin/premium/revoke",
      { orderId: "x" },
      { "x-admin-token": "salah",
        "cf-connecting-ip": `2001:db8:aaaa:bbbb::${i.toString(16)}` });
    assert.equal(r.status, 401, i);
  }
  let r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" },
    { "x-admin-token": "salah",
      "cf-connecting-ip": "2001:db8:aaaa:bbbb::9999" });
  assert.equal(r.status, 429);
  r = await call(env, "POST", "/admin/premium/revoke",
    { orderId: "x" },
    { "x-admin-token": "salah",
      "cf-connecting-ip": "2001:db8:cccc:dddd::1" });
  assert.equal(r.status, 401);
});

test("0857 entitlement payload stamp server, prefs klien tidak dipercaya", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "prefs@example.com");
  const payload = JSON.stringify({
    accounts: [{ uuid: "uuid-prefs-1" }],
    premium: { premium: true, plan: "permanent" },
    profile: { name: "X", premium: true, banner: "banner-premium" },
  });
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(350), payload, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  const got = JSON.parse((await r.json()).payload);
  assert.equal(got.premium.premium, false);
  assert.equal(got.premium.plan, null);
  assert.equal(got.profile.premium, undefined);
  assert.equal(got.profile.banner, "banner-premium");
  await checkoutPay(env, u.auth, "monthly", "MSG-PREFS");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(350), payload, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  const got2 = JSON.parse((await r.json()).payload);
  assert.equal(got2.premium.premium, true);
  assert.equal(got2.premium.plan, "monthly");
});

test("0857 re-auth Google: akun Google-only destruktif sesudah 30 menit", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  env.GOOGLE_CLIENT_ID = "client-0857";
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const sign = async (nonce) => {
    const now = nowSec();
    const head = b64({ alg: "RS256", kid: "kid-0857", typ: "JWT" });
    const payload = b64({ aud: "client-0857",
      iss: "https://accounts.google.com", exp: now + 600, iat: now - 5,
      email: "google-only@example.com", email_verified: true,
      sub: "sub-google-only", nonce });
    const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5",
      pair.privateKey, new TextEncoder().encode(`${head}.${payload}`));
    return `${head}.${payload}.${Buffer.from(sig).toString("base64url")}`;
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(
    JSON.stringify({ keys: [{ ...jwk, kid: "kid-0857",
      alg: "RS256", use: "sig" }] }),
    { headers: { "content-type": "application/json" } });
  try {
    let r = await call(env, "POST", "/auth/google",
      { idToken: await sign("n-login"), nonce: "n-login" });
    assert.equal(r.status, 200);
    const me = await r.json();
    const auth = { authorization: `Bearer ${me.token}` };
    r = await call(env, "PUT", "/sync/session",
      { linkId: link(360),
        payload: JSON.stringify({ accounts: [{ uuid: "uuid-gonly-1" }] }),
        expectedVersion: 0 }, auth);
    assert.equal(r.status, 200);
    ageAuth(env, me.accountId);
    r = await call(env, "DELETE", "/sync/session",
      { linkId: link(360), expectedVersion: 1 }, auth);
    assert.equal(r.status, 401);
    const reauthToken = await sign("n-reauth");
    r = await call(env, "DELETE", "/sync/session",
      { linkId: link(360), expectedVersion: 1,
        googleIdToken: reauthToken, nonce: "n-reauth" }, auth);
    assert.equal(r.status, 200);
    // Token re-auth yang sama tidak bisa di-replay.
    ageAuth(env, me.accountId);
    r = await call(env, "DELETE", "/account",
      { googleIdToken: reauthToken, nonce: "n-reauth" }, auth);
    assert.equal(r.status, 401);
  } finally { globalThis.fetch = origFetch; }
});

test("0857 integrasi me hasPassword/authProvider + linkId body error", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "integrasi-me@example.com");
  let r = await call(env, "GET", "/me", null, u.auth);
  assert.equal(r.status, 200);
  let me = await r.json();
  assert.equal(me.hasPassword, true);
  assert.equal(me.authProvider, "email");
  const payload = JSON.stringify({ accounts: [{ uuid: "uuid-integrasi-1" }] });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(370), payload, expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  // PUT beda-link 409 membawa linkId blob hidup + generasi.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(371), payload, expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409);
  let body = await r.json();
  assert.equal(body.linkId, link(370));
  assert.equal(body.blobVersion, 1);
  // DELETE CAS salah 409 membawa linkId blob hidup.
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(371), expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 409);
  body = await r.json();
  assert.equal(body.linkId, link(370));
  // DELETE sah lalu PUT link tombstone 409 membawa linkId +
  // generasi; PUT link baru diterima (kontrak rotasi app).
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(370), expectedVersion: 1 }, u.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(370), payload, expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 409);
  body = await r.json();
  assert.equal(body.linkId, link(370));
  assert.equal(body.blobVersion, 2);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(372), payload, expectedVersion: 2 }, u.auth);
  assert.equal(r.status, 200);
});
