import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  PLANS, PASSWORD_PBKDF2_ITERATIONS, maskEmail, hashPassword, verifyPassword, premiumStatus,
  applyPlan, lynkSignature, lynkSignatureV2, verifyLynkSignatureV2, parseLynkWebhook, payloadShape, validateSyncMetadata,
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
test("tanda tangan webhook lynk sesuai rumus resmi", async () => {
  // FAQ resmi Lynk: sha256_hex(str(grandTotal)+str(refId)+str(message_id)+MerchantKey)
  const sig = await lynkSignature(9000, "REF1", "MSG1", "merchant-secret");
  assert.equal(sig, createHash("sha256").update("9000REF1MSG1merchant-secret").digest("hex"));
  assert.match(sig, /^[0-9a-f]{64}$/);
  assert.notEqual(sig, await lynkSignature(49000, "REF1", "MSG1", "merchant-secret"));
  assert.notEqual(sig, await lynkSignature(9000, "REF1", "MSG1", "salah"));
});
test("parse webhook: utm_content order token", () => {
  const p = parseLynkWebhook({
    event: "payment.received", message_id: "M1",
    data: { grandTotal: 9000, message_data: { refId: "R1" },
      items: [{ block_id: "B1", utm_params: { utm_source: "nodvane", utm_content: "ORD1" } }] },
  });
  assert.deepEqual(p, { event: "payment.received", messageId: "M1", messageTitle: null,
    refId: "R1", grandTotal: 9000, customerPay: null, blockId: "B1", orderToken: "ORD1" });
});
test("metadata sync lemah ditolak", () => {
  const base = { version: 1, cipher: "aes-256-gcm",
    salt: "a".repeat(22), nonce: "b".repeat(16) };
  assert.equal(validateSyncMetadata({ ...base,
    kdf: { name: "argon2id", memoryKiB: 65536, iterations: 3, parallelism: 1 } }), null);
  assert.ok(validateSyncMetadata({ ...base,
    kdf: { name: "argon2id", memoryKiB: 8192, iterations: 1, parallelism: 1 } }));
  assert.ok(validateSyncMetadata({ ...base, kdf: { name: "pbkdf2-sha256", iterations: 1000 } }));
  assert.equal(validateSyncMetadata({ ...base,
    kdf: { name: "pbkdf2-sha256", iterations: 600000 } }), null);
  assert.ok(validateSyncMetadata({ ...base, cipher: "rc4",
    kdf: { name: "argon2id", memoryKiB: 65536, iterations: 3, parallelism: 1 } }));
});

test("parse webhook: JSON-string bersarang + varian field", () => {
  const p = parseLynkWebhook({
    event: "payment_received", event_id: "M2",
    data: JSON.stringify({ grand_total: 49000,
      message_data: JSON.stringify({ ref_id: "R2" }),
      items: JSON.stringify([{ uuid: "B2", utm_params: "utm_content=ORD2" }]) }),
  });
  assert.deepEqual(p, { event: "payment.received", messageId: "M2", messageTitle: null,
    refId: "R2", grandTotal: 49000, customerPay: null, blockId: "B2", orderToken: "ORD2" });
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
