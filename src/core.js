// Logika murni backend Akun & Premium Nodvane. Tanpa dependensi,
// jalan di Cloudflare Workers dan diuji lokal dengan node --test.

export const PLANS = {
  monthly: { id: "monthly", priceIdr: 9000, durationDays: 30 },
  permanent: { id: "permanent", priceIdr: 49000, durationDays: null },
};
export const OFFLINE_GRACE_DAYS = 7;
export const SYNC_BLOB_MAX_BYTES = 256 * 1024;
// PBKDF2-HMAC-SHA256 100.000: cap runtime Cloudflare Workers
// WebCrypto (di atas 100k deriveBits melempar NotSupportedError,
// terbukti register live 500 pada 600k, 1 Jan 2027). Di bawah
// rekomendasi OWASP 600k; kompensasi rate-limit login/register
// yang ada. Keputusan Limes 1 Jan 2027: coba 100.000.
export const PASSWORD_PBKDF2_ITERATIONS = 100000;
export const PASSWORD_MIN_LENGTH = 10;
export const PASSWORD_MAX_LENGTH = 256;
// Passphrase sync dibuka di HP, bukan server. Server hanya menolak
// metadata KDF lemah supaya blob tidak bisa diserang offline murah.
export const SYNC_KDF = {
  argon2id: { minMemoryKiB: 65536, minIterations: 3, minParallelism: 1 },
  pbkdf2Sha256: { minIterations: 600000 },
};

const enc = new TextEncoder();
export const nowSec = () => Math.floor(Date.now() / 1000);
export const randomId = () => crypto.randomUUID();
export function randomToken(bytes = 32) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return base64UrlEncode(b);
}
export function base64UrlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function base64UrlDecode(text) {
  const t = String(text).replace(/-/g, "+").replace(/_/g, "/");
  const padded = t + "=".repeat((4 - (t.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}
export async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export function timingSafeEqual(a, b) {
  const x = String(a ?? ""), y = String(b ?? "");
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}
export function maskEmail(email) {
  const [local, domain] = String(email).split("@");
  if (!domain) return "***";
  const head = local.slice(0, 1);
  return `${head}${"*".repeat(Math.max(2, Math.min(6, local.length - 1)))}@${domain}`;
}
export function normalizeEmail(email) {
  const e = String(email ?? "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254 ? e : null;
}

export async function hashPassword(password, iterations = PASSWORD_PBKDF2_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return `pbkdf2-sha256$${iterations}$${base64UrlEncode(salt)}$${base64UrlEncode(new Uint8Array(bits))}`;
}
export async function verifyPassword(password, stored) {
  const parts = String(stored ?? "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2-sha256") return false;
  const iterations = Number(parts[1]);
  // Hash lama >100k tidak bisa diverifikasi runtime Workers;
  // tolak rapi (false), jangan melempar 500 ke login.
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 100000) return false;
  try {
    const salt = base64UrlDecode(parts[2]);
    const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
    return timingSafeEqual(base64UrlEncode(new Uint8Array(bits)), parts[3]);
  } catch { return false; }
}

// Status Premium dari baris entitlement. graceUntil hanya untuk
// pemakaian offline sesudah cek online terakhir berhasil; server
// tetap sumber kebenaran saat online.
export function premiumStatus(row, at = nowSec()) {
  if (!row || row.revoked_at) {
    return { premium: false, plan: null, premiumUntil: null, graceUntil: null, checkedAt: at };
  }
  if (row.plan === "permanent") {
    return { premium: true, plan: "permanent", premiumUntil: null,
      graceUntil: at + OFFLINE_GRACE_DAYS * 86400, checkedAt: at };
  }
  const until = row.premium_until ?? 0;
  const active = until > at;
  return { premium: active, plan: active ? "monthly" : null,
    premiumUntil: until || null,
    graceUntil: active ? Math.min(until, at + OFFLINE_GRACE_DAYS * 86400) : null,
    checkedAt: at };
}

// Aktivasi/perpanjangan sesudah pembayaran terverifikasi.
// Bulanan menumpuk dari akhir masa aktif (bukan dari sekarang)
// supaya bayar lebih awal tidak membuang sisa hari.
export function applyPlan(row, planId, at = nowSec()) {
  const plan = Object.hasOwn(PLANS, planId) ? PLANS[planId] : null;
  if (!plan) return null;
  if (planId === "permanent") return { plan: "permanent", premium_until: null };
  // Link bulanan lama yang dibayar sesudah Permanen aktif tidak
  // boleh menurunkan entitlement menjadi bulanan.
  if (row && row.plan === "permanent" && !row.revoked_at)
    return { plan: "permanent", premium_until: null };
  const base = row && row.plan === "monthly" && row.premium_until > at && !row.revoked_at
    ? row.premium_until : at;
  return { plan: "monthly", premium_until: base + plan.durationDays * 86400 };
}

// Hitung ulang entitlement dari order PAID yang tersisa (sesudah
// refund). Replay kronologis paid_at: bulanan bertumpuk, permanen
// menang, refund permanen jatuh kembali ke bulanan yang masih ada.
// Null bila tidak ada order paid tersisa.
export function recomputeEntitlement(paidOrders) {
  const sorted = [...(paidOrders ?? [])].sort((a, b) =>
    (a.paid_at ?? a.created_at ?? 0) - (b.paid_at ?? b.created_at ?? 0));
  let row = null;
  for (const o of sorted) {
    const next = applyPlan(row, o.plan, o.paid_at ?? o.created_at ?? nowSec());
    if (next) row = { ...next, revoked_at: null };
  }
  return row ? { plan: row.plan, premium_until: row.premium_until } : null;
}

// Status efektif + kategori alasan order untuk pemiliknya. Pending
// lewat 7 hari dilaporkan expired (sama seperti gerbang webhook).
export const ORDER_PENDING_TTL_SEC = 7 * 86400;
export function orderStatusReason(order, at = nowSec()) {
  if (!order) return { status: null, reason: "unknown" };
  if (order.status === "pending" && at - order.created_at > ORDER_PENDING_TTL_SEC)
    return { status: "expired", reason: "order_expired" };
  const reasons = { pending: "awaiting_payment", paid: null,
    expired: "payment_expired", refunded: "refunded" };
  return { status: order.status,
    reason: Object.hasOwn(reasons, order.status) ? reasons[order.status] : "unknown" };
}

// Tanda tangan webhook Lynk v1 (deprecated, FAQ Open API Lynk.id):
// sha256_hex(str(grandTotal) + str(refId) + str(message_id) + MerchantKey)
// grandTotal = data.message_data.totals.grandTotal.
export async function lynkSignature(grandTotal, refId, messageId, merchantKey) {
  const total = Number.isInteger(Number(grandTotal)) ? String(Number(grandTotal)) : String(grandTotal);
  return sha256Hex(`${total}${refId}${messageId}${merchantKey}`);
}

// Tanda tangan webhook Lynk v2 (resmi, api.lynk.id/docs):
// lowercase hex HMAC-SHA256(key=MerchantKey,
//   message=X-Lynk-Timestamp + "\n" + raw_body_persis).
// Timestamp unix detik, toleransi 5 menit anti-replay.
export const LYNK_TIMESTAMP_TOLERANCE_SEC = 300;
export async function lynkSignatureV2(timestamp, rawBody, merchantKey) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(String(merchantKey)),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign(
    "HMAC", key, enc.encode(`${timestamp}\n${rawBody}`));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export async function verifyLynkSignatureV2(
  timestamp, rawBody, given, merchantKey, at = nowSec()) {
  if (!/^\d+$/.test(String(timestamp ?? ""))) return false;
  if (Math.abs(at - Number(timestamp)) > LYNK_TIMESTAMP_TOLERANCE_SEC) return false;
  const expected = await lynkSignatureV2(timestamp, rawBody, merchantKey);
  return timingSafeEqual(expected, String(given ?? "").trim().toLowerCase());
}

// Ekstraksi payload webhook. Bentuk persis wajib dicocokkan dengan
// webhook uji nyata; parser menerima varian field FAQ resmi plus
// JSON-string bersarang (data/message_data/items/utm_params sebagai
// string). Pelonggaran ekstraksi aman: aktivasi tetap wajib
// signature Merchant Key atas grandTotal+refId+message_id hasil
// ekstraksi, jadi field salah tebak hanya berujung 401.
function asObject(v) {
  if (v && typeof v === "object") return v;
  if (typeof v === "string" && v.trim()) {
    try { const p = JSON.parse(v); if (p && typeof p === "object") return p; } catch {}
    try { return Object.fromEntries(new URLSearchParams(v)); } catch {}
  }
  return {};
}
function normalizeEvent(v) {
  if (typeof v !== "string") return null;
  const e = v.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (e === "payment_received") return "payment.received";
  if (e === "payment_expired") return "payment.expired";
  return e || null;
}
export function parseLynkWebhook(body) {
  const root = asObject(body);
  const data = asObject(root.data ?? root);
  const md = asObject(data.message_data ?? data.messageData ?? root.message_data);
  const totals = asObject(md.totals ?? data.totals ?? root.totals);
  let items = md.items ?? data.items ?? root.items ?? [];
  if (typeof items === "string") items = asObject(items);
  if (items && !Array.isArray(items)) items = [items];
  const itemList = (Array.isArray(items) ? items : []).map(asObject);
  const withUtm = itemList.find((it) => {
    const u = asObject(it.utm_params ?? it.utmParams ?? it.utm);
    return u.utm_content ?? u.content;
  });
  const first = withUtm ?? itemList[0] ?? {};
  const utm = asObject(first.utm_params ?? first.utmParams ?? first.utm ??
    md.utm_params ?? data.utm_params);
  return {
    event: normalizeEvent(root.event ?? root.type ?? root.event_type ??
      data.event ?? data.type ?? data.event_type ?? md.event ?? null),
    messageId: data.message_id ?? data.messageId ?? data.event_id ??
      root.message_id ?? root.messageId ?? root.event_id ??
      md.message_id ?? md.messageId ?? null,
    messageTitle: data.message_title ?? root.message_title ?? null,
    refId: md.refId ?? md.ref_id ?? md.reference_id ?? data.refId ??
      data.ref_id ?? data.reference_id ?? data.order_id ?? data.orderId ??
      data.transaction_id ?? data.invoice_id ??
      root.refId ?? root.ref_id ?? root.order_id ?? null,
    grandTotal: totals.grandTotal ?? totals.grand_total ??
      data.grandTotal ?? data.grand_total ?? md.grandTotal ??
      md.grand_total ?? root.grandTotal ?? root.grand_total ??
      data.total ?? md.total ?? null,
    customerPay: totals.customerPay ?? totals.customer_pay ?? null,
    blockId: first.uuid ?? first.block_id ?? first.blockId ?? null,
    orderToken: utm.utm_content ?? utm.content ?? null,
  };
}

// Bentuk payload untuk diagnostik: nama field + tipe + panjang saja.
// Nilai TIDAK pernah ikut (email, token, signature, nominal, id
// semua disembunyikan), jadi aman masuk log/audit.
const safeKey = (k) => String(k).slice(0, 64).replace(/[^A-Za-z0-9_.-]/g, "?");
export function payloadShape(v, depth = 0) {
  if (v === null || v === undefined) return "null";
  if (Array.isArray(v))
    return `array(${v.length})` + (v.length && depth < 3 ? `[${payloadShape(v[0], depth + 1)}]` : "");
  if (typeof v === "object") {
    const keys = Object.keys(v).sort();
    if (depth >= 3) return `object(${keys.length}keys)`;
    const shown = keys.slice(0, 32)
      .map((k) => `${safeKey(k)}:${payloadShape(v[k], depth + 1)}`).join(",");
    return `{${shown}${keys.length > 32 ? ",…" : ""}}`;
  }
  if (typeof v === "string") return `string(${v.length})`;
  return typeof v; // number | boolean
}
export function safeEventName(v) {
  return typeof v === "string" && /^[A-Za-z0-9._-]{1,64}$/.test(v) ? v : null;
}

export function validateSyncMetadata(meta) {
  if (!meta || typeof meta !== "object") return "metadata wajib";
  if (meta.version !== 1) return "versi tidak dikenal";
  if (meta.cipher !== "aes-256-gcm" && meta.cipher !== "xchacha20poly1305") return "cipher tidak dikenal";
  if (typeof meta.salt !== "string" || meta.salt.length < 22 || meta.salt.length > 64) return "salt tidak valid";
  if (typeof meta.nonce !== "string" || meta.nonce.length < 16 || meta.nonce.length > 64) return "nonce tidak valid";
  const kdf = meta.kdf ?? {};
  if (kdf.name === "argon2id") {
    const m = SYNC_KDF.argon2id;
    if (!(kdf.memoryKiB >= m.minMemoryKiB && kdf.iterations >= m.minIterations &&
          kdf.parallelism >= m.minParallelism)) return "argon2id terlalu lemah";
  } else if (kdf.name === "pbkdf2-sha256") {
    if (!(kdf.iterations >= SYNC_KDF.pbkdf2Sha256.minIterations)) return "pbkdf2 terlalu lemah";
  } else return "kdf tidak dikenal";
  return null;
}
