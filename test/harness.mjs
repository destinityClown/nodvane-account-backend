// Harness bersama tes backend: shim D1 di atas SQLite lokal
// (batch transaksional + meta.changes seperti D1), tangkap email
// Brevo untuk mengambil kode verifikasi/reset seperti mailbox
// pemilik, dan helper webhook v2. Bukti alur handler, bukan
// bukti Cloudflare produksi.
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";
import { lynkSignatureV2 } from "../src/core.js";

export const sentEmails = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  if (String(url).includes("api.brevo.com")) {
    const body = JSON.parse(init.body);
    sentEmails.push({ to: body.to?.[0]?.email, text: body.textContent, body });
    return new Response(JSON.stringify({ messageId: "uji" }), { status: 201 });
  }
  return realFetch(url, init);
};
export function lastTokenFor(email) {
  const mail = [...sentEmails].reverse().find((m) => m.to === email);
  const m = mail?.text.match(/Kode Nodvane: (\S+)/);
  if (!m) throw new Error(`tidak ada email token untuk ${email}`);
  return m[1];
}

export function makeEnv(schemaSql = null) {
  const db = new DatabaseSync(":memory:");
  db.exec(schemaSql ?? readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  const stmt = (sql, params = []) => ({
    bind: (...p) => stmt(sql, p),
    first: async () => db.prepare(sql).get(...params) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...params) }),
    run: async () => {
      const info = db.prepare(sql).run(...params);
      return { meta: { changes: Number(info.changes) } };
    },
    _sql: sql, _params: params,
  });
  return {
    _db: db,
    DB: { prepare: (sql) => stmt(sql),
      batch: async (stmts) => {
        db.exec("BEGIN");
        try {
          const out = stmts.map((s) => {
            const info = db.prepare(s._sql).run(...s._params);
            return { meta: { changes: Number(info.changes) } };
          });
          db.exec("COMMIT");
          return out;
        } catch (e) { db.exec("ROLLBACK"); throw e; }
      } },
    BREVO_API_KEY: "test-brevo",
    MAIL_FROM: "Nodvane <pengirim@example.com>",
    LYNK_MERCHANT_KEY: "test-merchant-key",
    LYNK_CHECKOUT_URL_MONTHLY: "https://lynk.id/contoh/premium-bulanan",
    LYNK_CHECKOUT_URL_PERMANENT: "https://lynk.id/contoh/premium-permanen",
    LYNK_BLOCK_MONTHLY: "block-bulanan",
    LYNK_BLOCK_PERMANENT: "block-permanen",
    ADMIN_TOKEN: "test-admin-token-0123456789abcdef",
  };
}
export const call = (env, method, path, body, headers = {}) => worker.fetch(new Request(
  `https://backend.test${path}`, { method,
    headers: { "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.10", ...headers },
    body: body ? JSON.stringify(body) : undefined }), env);

export async function makeUser(env, email, password = "password-uji-123") {
  let r = await call(env, "POST", "/auth/register", { email, password });
  if (r.status !== 202) throw new Error(`register ${email}: ${r.status}`);
  r = await call(env, "POST", "/auth/verify-email",
    { token: lastTokenFor(email), password });
  if (r.status !== 200) throw new Error(`verify ${email}: ${r.status}`);
  r = await call(env, "POST", "/auth/login", { email, password });
  const me = await r.json();
  if (r.status !== 200) throw new Error(`login ${email}: ${r.status}`);
  return { me, auth: { authorization: `Bearer ${me.token}` }, password };
}
export const BLOCKS = { monthly: "block-bulanan", permanent: "block-permanen" };
export const PRICES = { monthly: 9000, permanent: 49000 };
// Secret sync dummy harness: base64 32 byte, BUKAN nilai produksi.
export const SYNC_SECRET = Buffer.alloc(32, 7).toString("base64");
// linkId format UUID kanonis seperti yang dibuat aplikasi.
export const link = (n) =>
  `11111111-2222-4333-8444-${String(n).padStart(12, "0")}`;

export async function sendWebhook(env, payload, headers = {}) {
  const raw = JSON.stringify(payload);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = await lynkSignatureV2(ts, raw, "test-merchant-key");
  return worker.fetch(new Request("https://backend.test/webhooks/lynk", {
    method: "POST",
    headers: { "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.20",
      "x-lynk-timestamp": ts, "x-lynk-signature-v2": sig, ...headers },
    body: raw }), env);
}
export async function payOrder(env, orderId, plan, msg, extra = {}) {
  const payload = { event: "payment.received",
    data: { message_id: msg,
      message_data: { refId: `REF-${msg}`,
        totals: { grandTotal: PRICES[plan], customerPay: PRICES[plan] },
        items: [{ uuid: BLOCKS[plan], utm_params: { utm_content: orderId } }] } },
    ...extra };
  return sendWebhook(env, payload);
}
export async function checkoutPay(env, auth, plan, msg) {
  const r = await call(env, "POST", "/premium/checkout", { plan }, auth);
  if (r.status !== 200) throw new Error(`checkout ${plan}: ${r.status}`);
  const { orderId } = await r.json();
  const w = await payOrder(env, orderId, plan, msg);
  if (w.status !== 200) throw new Error(`pay ${msg}: ${w.status}`);
  return orderId;
}
export { worker };
