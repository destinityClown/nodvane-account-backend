import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  PLANS, PASSWORD_PBKDF2_ITERATIONS, maskEmail, hashPassword, verifyPassword, premiumStatus,
  applyPlan, lynkSignatureV2, verifyLynkSignatureV2, parseLynkWebhook, payloadShape,
  validSyncLinkId, validateSyncPayload, syncPayloadCounts, parseSyncEncryptionKey,
  encryptSyncPayload, decryptSyncPayload, classifySyncMetadata,
  isAllowedCheckoutUrl, validateGoogleClaims, syncAad, syncMetaExtra,
} from "../src/core.js";

test("harga keputusan owner", () => {
  assert.equal(PLANS.monthly.priceIdr, 9000);
  assert.equal(PLANS.monthly.durationDays, 30);
  assert.equal(PLANS.permanent.priceIdr, 49000);
  assert.equal(PLANS.permanent.durationDays, null);
});
test("email disamarkan", () => {
  assert.equal(maskEmail("yfujust@gmail.com"), "y******@gmail.com");
  assert.ok(!maskEmail("ab@x.id").includes("ab@"));
});
test("password pbkdf2 bolak-balik", async () => {
  const h = await hashPassword("password-benar", 100000);
  assert.ok(await verifyPassword("password-benar", h));
  assert.ok(!(await verifyPassword("password-salah", h)));
});
test("pbkdf2 konstanta di bawah cap Workers 100k", async () => {
  assert.ok(PASSWORD_PBKDF2_ITERATIONS <= 100000);
  const h = await hashPassword("password-benar");
  assert.ok(h.startsWith(`pbkdf2-sha256$${PASSWORD_PBKDF2_ITERATIONS}$`));
  assert.ok(await verifyPassword("password-benar", h));
  assert.ok(!(await verifyPassword("password-salah", h)));
  // Hash lama 600k: ditolak rapi, bukan throw/500.
  const lama = h.replace("$100000$", "$600000$");
  assert.equal(await verifyPassword("password-benar", lama), false);
});
test("bulanan menumpuk dari akhir masa aktif", () => {
  const at = 1_700_000_000;
  const row = { plan: "monthly", premium_until: at + 10 * 86400, revoked_at: null };
  assert.equal(applyPlan(row, "monthly", at).premium_until, at + 40 * 86400);
  assert.equal(applyPlan(null, "monthly", at).premium_until, at + 30 * 86400);
  assert.deepEqual(applyPlan(row, "permanent", at), { plan: "permanent", premium_until: null });
  assert.deepEqual(applyPlan({ plan: "permanent", premium_until: null, revoked_at: null }, "monthly", at),
    { plan: "permanent", premium_until: null });
});
test("status premium + tenggang offline 7 hari", () => {
  const at = 1_700_000_000;
  const s = premiumStatus({ plan: "monthly", premium_until: at + 30 * 86400 }, at);
  assert.equal(s.premium, true);
  assert.equal(s.graceUntil, at + 7 * 86400);
  assert.equal(premiumStatus({ plan: "monthly", premium_until: at - 1 }, at).premium, false);
  assert.equal(premiumStatus({ plan: "permanent", revoked_at: at }, at).premium, false);
  assert.equal(premiumStatus(null, at).premium, false);
});
test("parse webhook: utm_content order token", () => {
  const p = parseLynkWebhook({
    event: "payment.received", message_id: "M1",
    data: { grandTotal: 9000, message_data: { refId: "R1" },
      items: [{ block_id: "B1", utm_params: { utm_source: "nodvane", utm_content: "ORD1" } }] },
  });
  assert.deepEqual(p, { event: "payment.received", messageId: "M1", messageTitle: null,
    refId: "R1", grandTotal: 9000, customerPay: null, blockId: "B1", blockIds: ["B1"], orderToken: "ORD1" });
});
test("sync v2: linkId + payload + secret + enkripsi AAD user", async () => {
  assert.ok(validSyncLinkId("11111111-2222-4333-8444-000000000001"));
  assert.ok(validSyncLinkId("a".repeat(32)));
  assert.ok(!validSyncLinkId("a".repeat(16)));
  assert.ok(!validSyncLinkId("link-utama-123456"));
  assert.ok(!validSyncLinkId("pendek"));
  assert.ok(!validSyncLinkId("a".repeat(129)));
  assert.ok(!validSyncLinkId("ada spasi di sini!!"));
  assert.ok(!validSyncLinkId(1234567890123456));
  assert.equal(validateSyncPayload('{"accounts":[]}'), null);
  assert.ok(validateSyncPayload(""));
  assert.ok(validateSyncPayload("bukan json"));
  assert.ok(validateSyncPayload("[1,2]"));
  assert.ok(validateSyncPayload("42"));
  assert.ok(validateSyncPayload(null));
  // Secret dummy tes: base64 tepat 32 byte valid, selain itu null.
  const dummy = Buffer.alloc(32, 7).toString("base64");
  const key = parseSyncEncryptionKey(dummy);
  assert.equal(key.length, 32);
  assert.equal(parseSyncEncryptionKey(undefined), null);
  assert.equal(parseSyncEncryptionKey(""), null);
  assert.equal(parseSyncEncryptionKey(Buffer.alloc(16, 7).toString("base64")), null);
  assert.equal(parseSyncEncryptionKey("bukan base64!!"), null);
  const payload = JSON.stringify({ sesi: "rahasia-uji", akun: [1, 2] });
  const { ciphertext, nonce } = await encryptSyncPayload(key, "user-1", payload);
  assert.ok(!ciphertext.includes("rahasia"));
  assert.equal(await decryptSyncPayload(key, "user-1", ciphertext, nonce), payload);
  // AAD user lain / kunci lain: gagal buka, bukan plaintext.
  await assert.rejects(decryptSyncPayload(key, "user-2", ciphertext, nonce));
  await assert.rejects(decryptSyncPayload(
    parseSyncEncryptionKey(Buffer.alloc(32, 9).toString("base64")),
    "user-1", ciphertext, nonce));
  // Klasifikasi: v2 dikenali, legacy v1/rusak = legacy.
  assert.deepEqual(classifySyncMetadata(JSON.stringify(
    { v: 2, cipher: "aes-256-gcm", linkId: "a".repeat(32), nonce: "b".repeat(16) })),
    { kind: "v2", linkId: "a".repeat(32), nonce: "b".repeat(16), aad: 1, counts: null });
  // aad:3 wajib metadata hitungan lengkap; kurang = legacy.
  assert.equal(classifySyncMetadata(JSON.stringify(
    { v: 2, cipher: "aes-256-gcm", linkId: "a".repeat(32), nonce: "b".repeat(16),
      aad: 3, accounts: 1 })).kind, "legacy");
  assert.deepEqual(classifySyncMetadata(JSON.stringify(
    { v: 2, cipher: "aes-256-gcm", linkId: "a".repeat(32), nonce: "b".repeat(16),
      aad: 3, accounts: 1, externalAgents: 0, profile: true, empty: false })).counts,
    { accounts: 1, externalAgents: 0, hasProfile: true, empty: false });
  assert.equal(classifySyncMetadata(JSON.stringify(
    { version: 1, cipher: "aes-256-gcm", salt: "a".repeat(22),
      nonce: "b".repeat(16), kdf: { name: "argon2id" } })).kind, "legacy");
  assert.equal(classifySyncMetadata("bukan json").kind, "legacy");
});

test("parse webhook: JSON-string bersarang + varian field", () => {
  const p = parseLynkWebhook({
    event: "payment_received", event_id: "M2",
    data: JSON.stringify({ grand_total: 49000,
      message_data: JSON.stringify({ ref_id: "R2" }),
      items: JSON.stringify([{ uuid: "B2", utm_params: "utm_content=ORD2" }]) }),
  });
  assert.deepEqual(p, { event: "payment.received", messageId: "M2", messageTitle: null,
    refId: "R2", grandTotal: 49000, customerPay: null, blockId: "B2", blockIds: ["B2"], orderToken: "ORD2" });
});
test("payloadShape: bentuk saja, nilai tidak bocor", () => {
  const shape = payloadShape({ event: "payment.received",
    customer: { email: "rahasia@example.com" }, data: { grandTotal: 9000, items: [{ id: "x" }] } });
  assert.ok(shape.includes("email:string(19)"));
  assert.ok(shape.includes("grandTotal:number"));
  assert.ok(!shape.includes("rahasia") && !shape.includes("9000") && !shape.includes("payment"));
});

test("parse webhook payload resmi data.message_data totals items utm", () => {
  const p = parseLynkWebhook({
    event: "payment.received",
    data: { message_id: "API_CALL_1", message_title: "",
      message_data: { refId: "REF-RESMI",
        items: [{ title: "Lain", uuid: "UUID-LAIN", utm_params: {} },
          { title: "Premium", uuid: "UUID-PREM",
            utm_params: { utm_source: "nodvane", utm_content: "ORD-RESMI", utm_type: "x" } }],
        totals: { grandTotal: 4600, customerPay: 9000, convenienceFee: -4400 } } },
  });
  assert.equal(p.messageId, "API_CALL_1");
  assert.equal(p.refId, "REF-RESMI");
  assert.equal(p.grandTotal, 4600);
  assert.equal(p.customerPay, 9000);
  assert.equal(p.blockId, "UUID-PREM");
  assert.equal(p.orderToken, "ORD-RESMI");
});
test("signature v2 test vector resmi + toleransi timestamp", async () => {
  const raw = '{"event": "payment.received", "data": {"message_id": "API_CALL_1795400000000000_1234567", "message_data": {"refId": "0481f96ff032bb60b704c9f140f93c91", "totals": {"grandTotal": 59000}}}}';
  const sig = await lynkSignatureV2("1795400000", raw, "lynk-test-merchant-key");
  assert.equal(sig, "89bd033c4cb5f854981e321a91eca5cb19bc100de09df73358dc6d1b0c9f8f0a");
  assert.ok(await verifyLynkSignatureV2("1795400000", raw, sig, "lynk-test-merchant-key", 1795400001));
  assert.ok(!(await verifyLynkSignatureV2("1795400000", raw, sig, "lynk-test-merchant-key", 1795400000 + 301)));
  assert.ok(!(await verifyLynkSignatureV2("1795400000", raw + " ", sig, "lynk-test-merchant-key", 1795400001)));
  assert.ok(!(await verifyLynkSignatureV2("bukan-angka", raw, sig, "lynk-test-merchant-key", 1795400001)));
});

test("recompute entitlement dari order paid tersisa", async () => {
  const { recomputeEntitlement, orderStatusReason } = await import("../src/core.js");
  const at = 1_700_000_000;
  assert.equal(recomputeEntitlement([]), null);
  // Dua bulanan hari sama bertumpuk 60 hari; satu tersisa 30 hari.
  const two = [
    { plan: "monthly", paid_at: at, created_at: at },
    { plan: "monthly", paid_at: at, created_at: at },
  ];
  assert.equal(recomputeEntitlement(two).premium_until, at + 60 * 86400);
  assert.equal(recomputeEntitlement([two[1]]).premium_until, at + 30 * 86400);
  // Permanen menang; tanpa permanen jatuh ke bulanan.
  assert.deepEqual(recomputeEntitlement([...two,
    { plan: "permanent", paid_at: at + 86400, created_at: at }]),
    { plan: "permanent", premium_until: null });
  assert.equal(recomputeEntitlement(two).plan, "monthly");
  assert.deepEqual(orderStatusReason({ status: "pending", created_at: at }, at),
    { status: "pending", reason: "awaiting_payment" });
  assert.deepEqual(orderStatusReason({ status: "pending", created_at: at }, at + 8 * 86400),
    { status: "expired", reason: "order_expired" });
  assert.deepEqual(orderStatusReason({ status: "paid", created_at: at }, at),
    { status: "paid", reason: null });
});

test("kosong menyeluruh: Muse + external + cookie + profil + kunci asing", () => {
  const empty = { schemaVersion: 4, accounts: [], accountCookies: {},
    externalAgents: [], profile: {}, profileReset: true };
  assert.equal(syncPayloadCounts(empty).empty, true);
  assert.equal(syncPayloadCounts({ ...empty, accounts: [1] }).empty, false);
  assert.equal(syncPayloadCounts({ ...empty, externalAgents: [1] }).empty, false);
  assert.equal(syncPayloadCounts({ ...empty, accountCookies: { a: "x" } }).empty, false);
  assert.equal(syncPayloadCounts({ ...empty, profile: { name: "Limes" } }).empty, true); // profil-saja = kosong ketat
  assert.equal(syncPayloadCounts({ ...empty, profile: { name: "" } }).empty, true);
  assert.equal(syncPayloadCounts({ ...empty, asing: { isi: 1 } }).empty, false);
  assert.deepEqual(syncPayloadCounts({ accounts: [1, 2], externalAgents: [1],
    profile: { name: "x" } }),
    { accounts: 2, externalAgents: 1, hasProfile: true, empty: false });
});

test("stamp owner klien wajib cocok sesi; AAD v3 memuat metadata+owner", async () => {
  assert.ok(validateSyncPayload(
    JSON.stringify({ accounts: [], ownerAccountId: "orang-lain" }), "user-1"));
  assert.ok(validateSyncPayload(
    JSON.stringify({ accounts: [], ownerEmailMasked: "x**@example.com" }),
    "user-1", "u**@example.com"));
  assert.equal(validateSyncPayload(
    JSON.stringify({ accounts: [], ownerAccountId: "user-1",
      ownerEmailMasked: "u**@example.com" }), "user-1", "u**@example.com"), null);
  // Mask-only (tanpa accountId) bukan identitas: ditolak walau
  // masknya sama persis dengan sesi login.
  assert.ok(validateSyncPayload(
    JSON.stringify({ accounts: [], ownerEmailMasked: "u**@example.com" }),
    "user-1", "u**@example.com"));
  const key = parseSyncEncryptionKey(Buffer.alloc(32, 7).toString("base64"));
  const counts = { accounts: 1, externalAgents: 0, hasProfile: false, empty: false };
  const aad = syncAad("user-1", "a".repeat(32), 3, syncMetaExtra(counts, "user-1"));
  const { ciphertext, nonce } = await encryptSyncPayload(key, "user-1", "isi", aad);
  assert.equal(await decryptSyncPayload(key, "user-1", ciphertext, nonce, aad), "isi");
  // Metadata diubah (accounts 1 -> 0): AAD beda, gagal buka.
  const tampered = syncAad("user-1", "a".repeat(32), 3,
    syncMetaExtra({ ...counts, accounts: 0, empty: true }, "user-1"));
  await assert.rejects(decryptSyncPayload(key, "user-1", ciphertext, nonce, tampered));
});

test("checkout URL hanya host Lynk resmi https", () => {
  assert.ok(isAllowedCheckoutUrl("https://lynk.id/senshiner/abc/checkout"));
  assert.ok(isAllowedCheckoutUrl("https://www.lynk.id/abc"));
  assert.ok(!isAllowedCheckoutUrl("https://lynk.id.jahat.example/abc"));
  assert.ok(!isAllowedCheckoutUrl("https://jahat.example/lynk.id"));
  assert.ok(!isAllowedCheckoutUrl("http://lynk.id/abc"));
  assert.ok(!isAllowedCheckoutUrl("https://user:pass@lynk.id/abc"));
  assert.ok(!isAllowedCheckoutUrl("https://lynk.id:8443/abc"));
  assert.ok(!isAllowedCheckoutUrl("bukan-url"));
});

test("klaim Google: null/iat/nbf/nonce/aud ditolak rapi", () => {
  const at = 1_700_000_000;
  const header = { alg: "RS256", kid: "k1", typ: "JWT" };
  const payload = { aud: "client", iss: "https://accounts.google.com",
    exp: at + 600, iat: at - 60, email: "u@example.com",
    email_verified: true, sub: "sub-1" };
  assert.ok(validateGoogleClaims(header, payload, "client", at));
  assert.ok(!validateGoogleClaims(null, payload, "client", at));
  assert.ok(!validateGoogleClaims(header, null, "client", at));
  assert.ok(!validateGoogleClaims(header, [payload], "client", at));
  assert.ok(!validateGoogleClaims({ ...header, kid: null }, payload, "client", at));
  assert.ok(!validateGoogleClaims(header, { ...payload, aud: ["client"] }, "client", at));
  assert.ok(!validateGoogleClaims(header, { ...payload, iat: at + 3600 }, "client", at));
  assert.ok(!validateGoogleClaims(header, { ...payload, iat: at - 7200 }, "client", at));
  assert.ok(!validateGoogleClaims(header, { ...payload, nbf: at + 3600 }, "client", at));
  assert.ok(validateGoogleClaims(header, { ...payload, nbf: at - 60 }, "client", at));
  assert.ok(!validateGoogleClaims(header, { ...payload, nonce: "abc" }, "client", at));
  assert.ok(!validateGoogleClaims(header, payload, "client", at, "abc"));
  assert.ok(validateGoogleClaims(header, { ...payload, nonce: "abc" }, "client", at, "abc"));
  assert.ok(!validateGoogleClaims(header, { ...payload, nonce: "abc" }, "client", at, "xyz"));
});
