import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  PLANS, maskEmail, hashPassword, verifyPassword, premiumStatus,
  applyPlan, lynkSignature, parseLynkWebhook, payloadShape, validateSyncMetadata,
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
test("bulanan menumpuk dari akhir masa aktif", () => {
  const at = 1_700_000_000;
  const row = { plan: "monthly", premium_until: at + 10 * 86400, revoked_at: null };
  assert.equal(applyPlan(row, "monthly", at).premium_until, at + 40 * 86400);
  assert.equal(applyPlan(null, "monthly", at).premium_until, at + 30 * 86400);
  assert.deepEqual(applyPlan(row, "permanent", at), { plan: "permanent", premium_until: null });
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
  assert.deepEqual(p, { event: "payment.received", messageId: "M1", refId: "R1",
    grandTotal: 9000, blockId: "B1", orderToken: "ORD1" });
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
  assert.deepEqual(p, { event: "payment.received", messageId: "M2", refId: "R2",
    grandTotal: 49000, blockId: "B2", orderToken: "ORD2" });
});
test("payloadShape: bentuk saja, nilai tidak bocor", () => {
  const shape = payloadShape({ event: "payment.received",
    customer: { email: "rahasia@example.com" }, data: { grandTotal: 9000, items: [{ id: "x" }] } });
  assert.ok(shape.includes("email:string(19)"));
  assert.ok(shape.includes("grandTotal:number"));
  assert.ok(!shape.includes("rahasia") && !shape.includes("9000") && !shape.includes("payment"));
});
