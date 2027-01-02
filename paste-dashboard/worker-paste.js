// Nodvane backend Akun & Premium — SINGLE FILE siap paste dashboard Cloudflare Workers.
// Cara: Workers & Pages > Create > Worker > Edit code > hapus isi > paste file ini > Deploy.
// Binding wajib: D1 binding bernama DB (Settings > Bindings).
// Vars (bukan secret): GOOGLE_CLIENT_ID, LYNK_CHECKOUT_URL_MONTHLY, LYNK_CHECKOUT_URL_PERMANENT,
//   LYNK_BLOCK_MONTHLY, LYNK_BLOCK_PERMANENT, MAIL_FROM
// Secrets (Settings > Variables and Secrets, tipe Secret): LYNK_MERCHANT_KEY, BREVO_API_KEY (atau RESEND_API_KEY), ADMIN_TOKEN,
//   SYNC_ENCRYPTION_KEY (base64 32 byte; tanpa ini /auth/config sync=false dan PUT/GET /sync/session v2 menjawab 503)
// API key Lynk TIDAK dibutuhkan. Tanpa konfigurasi lengkap endpoint terkait menjawab 501.
// DIHASILKAN MEKANIS dari src/core.js + src/index.js oleh scripts/build-paste.mjs.
// JANGAN edit manual: ubah src/, lalu npm run build:paste.

// Logika murni backend Akun & Premium Nodvane. Tanpa dependensi,
// jalan di Cloudflare Workers dan diuji lokal dengan node --test.

const PLANS = {
  monthly: { id: "monthly", priceIdr: 9000, durationDays: 30 },
  permanent: { id: "permanent", priceIdr: 49000, durationDays: null },
};
const OFFLINE_GRACE_DAYS = 7;
// Sync sesi otomatis v2 (keputusan Limes 1 Jan 2027): tanpa tombol,
// tanpa passphrase. Payload JSON sesi maks ~384 KiB; server
// mengenkripsi AES-256-GCM dengan secret SYNC_ENCRYPTION_KEY.
// BUKAN end-to-end: operator pemegang secret + DB teknis bisa
// membuka isi sesi. Lihat THREAT-MODEL.md.
const SYNC_PAYLOAD_MAX_BYTES = 384 * 1024;
// PBKDF2-HMAC-SHA256 100.000: cap runtime Cloudflare Workers
// WebCrypto (di atas 100k deriveBits melempar NotSupportedError,
// terbukti register live 500 pada 600k, 1 Jan 2027). Di bawah
// rekomendasi OWASP 600k; kompensasi rate-limit login/register
// yang ada. Keputusan Limes 1 Jan 2027: coba 100.000.
const PASSWORD_PBKDF2_ITERATIONS = 100000;
const PASSWORD_MIN_LENGTH = 10;
const PASSWORD_MAX_LENGTH = 256;


const enc = new TextEncoder();
const nowSec = () => Math.floor(Date.now() / 1000);
const randomId = () => crypto.randomUUID();
function randomToken(bytes = 32) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return base64UrlEncode(b);
}
function base64UrlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64UrlDecode(text) {
  const t = String(text).replace(/-/g, "+").replace(/_/g, "/");
  const padded = t + "=".repeat((4 - (t.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}
async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  const x = String(a ?? ""), y = String(b ?? "");
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}
function maskEmail(email) {
  const [local, domain] = String(email).split("@");
  if (!domain) return "***";
  const head = local.slice(0, 1);
  return `${head}${"*".repeat(Math.max(2, Math.min(6, local.length - 1)))}@${domain}`;
}
function normalizeEmail(email) {
  const e = String(email ?? "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254 ? e : null;
}

async function hashPassword(password, iterations = PASSWORD_PBKDF2_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return `pbkdf2-sha256$${iterations}$${base64UrlEncode(salt)}$${base64UrlEncode(new Uint8Array(bits))}`;
}
async function verifyPassword(password, stored) {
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
function premiumStatus(row, at = nowSec()) {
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
function applyPlan(row, planId, at = nowSec()) {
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
function recomputeEntitlement(paidOrders) {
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
const ORDER_PENDING_TTL_SEC = 7 * 86400;
function orderStatusReason(order, at = nowSec()) {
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
async function lynkSignature(grandTotal, refId, messageId, merchantKey) {
  const total = Number.isInteger(Number(grandTotal)) ? String(Number(grandTotal)) : String(grandTotal);
  return sha256Hex(`${total}${refId}${messageId}${merchantKey}`);
}

// Tanda tangan webhook Lynk v2 (resmi, api.lynk.id/docs):
// lowercase hex HMAC-SHA256(key=MerchantKey,
//   message=X-Lynk-Timestamp + "\n" + raw_body_persis).
// Timestamp unix detik, toleransi 5 menit anti-replay.
const LYNK_TIMESTAMP_TOLERANCE_SEC = 300;
async function lynkSignatureV2(timestamp, rawBody, merchantKey) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(String(merchantKey)),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign(
    "HMAC", key, enc.encode(`${timestamp}\n${rawBody}`));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function verifyLynkSignatureV2(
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
function parseLynkWebhook(body) {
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
    // Block produk: checkout URL memakai slug block_id (mis.
    // m1j1xpx1y342), sedangkan item webhook membawa uuid internal
    // yang bisa berbeda. Kumpulkan semua kandidat identitas block
    // dari item bertoken; handler wajib menemukan slug/uuid yang
    // dikonfigurasi persis di salah satu field ini — block lain
    // tetap ditolak, tidak ada penerimaan block apa pun.
    blockId: first.uuid ?? first.block_id ?? first.blockId ?? null,
    blockIds: [...new Set([
      first.uuid, first.block_id, first.blockId, first.slug,
      first.block_slug, first.id, first.product_id, first.productId,
      asObject(first.block).id, asObject(first.block).slug,
      asObject(first.block).uuid,
    ].filter((v) => v != null && String(v).trim() !== "")
      .map((v) => String(v).trim()))],
    orderToken: utm.utm_content ?? utm.content ?? null,
  };
}

// Bentuk payload untuk diagnostik: nama field + tipe + panjang saja.
// Nilai TIDAK pernah ikut (email, token, signature, nominal, id
// semua disembunyikan), jadi aman masuk log/audit.
const safeKey = (k) => String(k).slice(0, 64).replace(/[^A-Za-z0-9_.-]/g, "?");
function payloadShape(v, depth = 0) {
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
function safeEventName(v) {
  return typeof v === "string" && /^[A-Za-z0-9._-]{1,64}$/.test(v) ? v : null;
}

// --- Sync sesi v2: enkripsi server-side AES-256-GCM ---
// linkId mengidentifikasi set sesi Muse yang tertaut ke akun
// Nodvane ini. Update hanya boleh dari linkId yang sama; linkId
// beda ditolak 409 supaya set lokal lain tidak menimpa sesi
// tersimpan. Mengganti tautan wajib DELETE eksplisit dulu.
const SYNC_LINK_ID_RE = /^[A-Za-z0-9_-]{16,128}$/;
function validSyncLinkId(v) {
  return typeof v === "string" && SYNC_LINK_ID_RE.test(v);
}
// Payload wajib string JSON objek (bukan array/skalar/kosong).
// Mengembalikan pesan error, atau null bila valid. Ukuran dicek
// terpisah sebagai 413 di handler.
function validateSyncPayload(payload, ownerAccountId = null) {
  if (typeof payload !== "string" || !payload.trim()) return "payload wajib";
  let parsed;
  try { parsed = JSON.parse(payload); } catch { return "payload bukan JSON"; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
    return "payload wajib objek JSON";
  if (!Array.isArray(parsed.accounts)) return "payload sesi tidak valid";
  if (parsed.externalAgents !== undefined && !Array.isArray(parsed.externalAgents))
    return "payload sesi tidak valid";
  if ("groupChats" in parsed || "directChats" in parsed || "activityTasks" in parsed)
    return "payload sesi tidak valid";
  if (parsed.ownerAccountId !== undefined &&
      (typeof parsed.ownerAccountId !== "string" ||
       (ownerAccountId && parsed.ownerAccountId !== ownerAccountId)))
    return "payload bukan milik akun ini";
  return null;
}
// Secret SYNC_ENCRYPTION_KEY: base64 (standar atau url) tepat
// 32 byte. Hilang/invalid -> null; handler menjawab 503 dan
// tidak pernah menyimpan plaintext sebagai gantinya.
function parseSyncEncryptionKey(value) {
  if (typeof value !== "string") return null;
  const t = value.trim();
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(t) || t.length % 4 === 1) return null;
  try {
    const bytes = base64UrlDecode(t);
    return bytes.length === 32 ? bytes : null;
  } catch { return null; }
}
async function syncCryptoKey(keyBytes, usage) {
  return crypto.subtle.importKey("raw", keyBytes,
    { name: "AES-GCM" }, false, [usage]);
}
// AAD tulisan baru (metadata aad:2) = user_id + linkId +
// blob_version: ciphertext tidak bisa dipindah antar user,
// antar tautan, atau di-rollback ke versi lain dengan metadata
// ditukar. Blob lama (tanpa aad) AAD-nya user_id saja; tetap
// bisa dibaca lalu termigrasi ke aad:2 pada PUT berikutnya.
function syncAad(userId, linkId, blobVersion) {
  return `nodvane-sync-v2\n${userId}\n${linkId}\n${blobVersion}`;
}
async function encryptSyncPayload(keyBytes, userId, payload, aad = null) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await syncCryptoKey(keyBytes, "encrypt");
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce,
      additionalData: enc.encode(aad ?? String(userId)) },
    key, enc.encode(payload));
  return { ciphertext: base64UrlEncode(new Uint8Array(ct)),
    nonce: base64UrlEncode(nonce) };
}
async function decryptSyncPayload(keyBytes, userId, ciphertext, nonce, aad = null) {
  const key = await syncCryptoKey(keyBytes, "decrypt");
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64UrlDecode(nonce),
      additionalData: enc.encode(aad ?? String(userId)) },
    key, base64UrlDecode(ciphertext));
  return new TextDecoder().decode(pt);
}
// Klasifikasi metadata blob tersimpan. v2 = format sync otomatis
// sekarang. Selain itu (v1 passphrase/KDF lama, metadata rusak
// atau tak dikenal) = legacy: tidak dibaca, tidak ditimpa,
// user taut ulang sesudah DELETE eksplisit.
function classifySyncMetadata(metadataText) {
  let meta = null;
  try { meta = JSON.parse(metadataText); } catch {}
  if (meta && meta.v === 2 && meta.cipher === "aes-256-gcm" &&
      validSyncLinkId(meta.linkId) &&
      typeof meta.nonce === "string" && meta.nonce.length >= 16 &&
      meta.nonce.length <= 64 &&
      (meta.aad === undefined || meta.aad === 2))
    return { kind: "v2", linkId: meta.linkId, nonce: meta.nonce,
      aad: meta.aad === 2 ? 2 : 1 };
  return { kind: "legacy" };
}

// Worker backend Akun & Premium Nodvane.
// Terdeploy di Cloudflare (Worker + D1 nodvane-account); konfigurasi
// google/email/checkout per plan dinyatakan jujur via /auth/config
// dan endpoint yang belum terkonfigurasi menjawab 501, bukan
// berpura-pura jalan. API key Lynk tidak dipakai jalur ini
// (checkout link + UTM + webhook Merchant Key) dan tidak boleh
// masuk aplikasi/repo.

const SESSION_DAYS = 90;
const BODY_MAX_BYTES = 64 * 1024;
// Payload sesi maks ~384 KiB; body JSON membungkusnya sebagai
// string ter-escape, jadi batas body lebih longgar dari payload.
const SYNC_BODY_MAX_BYTES = 1024 * 1024;
const WEBHOOK_BODY_MAX_BYTES = 256 * 1024;
// Semua respons API no-store: respons terautentikasi (/me, GET
// sync berisi sesi Muse, status Premium) tidak boleh singgah di
// cache perantara/browser; respons publik pun tidak ada yang
// perlu di-cache.
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status,
    headers: { "content-type": "application/json",
      "cache-control": "no-store", ...headers } });
const err = (status, code) => json({ error: code }, status);
const NO_STORE = { "cache-control": "no-store" };
class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const validNewPassword = (v) => typeof v === "string" &&
  v.length >= PASSWORD_MIN_LENGTH && v.length <= PASSWORD_MAX_LENGTH;

// Aplikasi Tauri Android memanggil API lintas origin dari WebView.
// Tanpa CORS, fetch JSON + Authorization gagal sebelum handler dan
// aplikasi salah melaporkannya sebagai tidak ada koneksi. Hanya
// origin WebView aplikasi sendiri yang diizinkan; webhook Lynk dan
// pemanggil server-ke-server tidak membutuhkan CORS.
const APP_ORIGINS = new Set([
  "https://tauri.localhost",
  "http://tauri.localhost",
  "tauri://localhost",
]);
function withCors(req, res) {
  const origin = req.headers.get("origin") ?? "";
  if (!APP_ORIGINS.has(origin)) return res;
  const headers = new Headers(res.headers);
  headers.set("access-control-allow-origin", origin);
  headers.set("vary", "Origin");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}
function corsPreflight(req) {
  const origin = req.headers.get("origin") ?? "";
  if (!APP_ORIGINS.has(origin)) return err(403, "origin ditolak");
  return new Response(null, { status: 204, headers: {
    "access-control-allow-origin": origin,
    "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
    "access-control-allow-headers": "authorization, content-type, if-match",
    "access-control-max-age": "86400",
    "vary": "Origin, Access-Control-Request-Headers",
  } });
}
function planConfig(env, planId) {
  // Nilai dashboard di-trim + URL wajib https valid; URL/block kedua
  // plan sama persis = salah paste, kedua plan tidak siap.
  const rawUrl = planId === "monthly" ? env.LYNK_CHECKOUT_URL_MONTHLY : env.LYNK_CHECKOUT_URL_PERMANENT;
  const rawBlock = planId === "monthly" ? env.LYNK_BLOCK_MONTHLY : env.LYNK_BLOCK_PERMANENT;
  const url = typeof rawUrl === "string" ? rawUrl.trim() : "";
  const block = typeof rawBlock === "string" ? rawBlock.trim() : "";
  let valid = Boolean(env.LYNK_MERCHANT_KEY && url && block);
  try { valid = valid && new URL(url).protocol === "https:"; } catch { valid = false; }
  const otherUrl = String(planId === "monthly" ? env.LYNK_CHECKOUT_URL_PERMANENT ?? "" : env.LYNK_CHECKOUT_URL_MONTHLY ?? "").trim();
  const otherBlock = String(planId === "monthly" ? env.LYNK_BLOCK_PERMANENT ?? "" : env.LYNK_BLOCK_MONTHLY ?? "").trim();
  if ((url && url === otherUrl) || (block && block === otherBlock)) valid = false;
  return { ready: valid, url, block };
}
function authConfig(env) {
  // Per plan: satu plan siap tidak menunggu plan lain. googleClientId
  // publik (bukan secret) supaya aplikasi bisa memulai login Google;
  // null bila belum dikonfigurasi owner.
  const checkoutMonthly = planConfig(env, "monthly").ready;
  const checkoutPermanent = planConfig(env, "permanent").ready;
  const googleClientId = typeof env.GOOGLE_CLIENT_ID === "string" &&
    env.GOOGLE_CLIENT_ID.trim() ? env.GOOGLE_CLIENT_ID.trim() : null;
  return {
    google: Boolean(googleClientId),
    googleClientId,
    email: Boolean(env.MAIL_FROM && (env.RESEND_API_KEY || env.BREVO_API_KEY)),
    checkoutMonthly,
    checkoutPermanent,
    checkout: checkoutMonthly || checkoutPermanent,
    // Sync sesi otomatis hanya siap bila secret enkripsi server
    // terpasang valid 32 byte; tanpa itu PUT/GET v2 menjawab 503.
    sync: Boolean(parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY)),
  };
}
function planCheckoutReady(env, planId) {
  const c = authConfig(env);
  return planId === "monthly" ? c.checkoutMonthly : c.checkoutPermanent;
}

async function bodyJson(req, maxBytes = BODY_MAX_BYTES) {
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (declared > maxBytes) throw new HttpError(413, "body terlalu besar");
  const text = await req.text().catch(() => "");
  if (new TextEncoder().encode(text).length > maxBytes)
    throw new HttpError(413, "body terlalu besar");
  try { return JSON.parse(text); } catch { return null; }
}
// Fetch keluar (Resend/JWKS) wajib timeout: penyedia menggantung
// tidak boleh menggantung request pengguna.
function fetchTimeoutMs(env) {
  const n = Number(env.FETCH_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? Math.min(10000, Math.max(100, n)) : 5000;
}
async function fetchWithTimeout(env, url, init = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), fetchTimeoutMs(env));
  try { return await fetch(url, { ...init, signal: ctrl.signal }); }
  finally { clearTimeout(timer); }
}
async function rateLimit(env, bucket, limit, windowSec = 3600) {
  const w = Math.floor(nowSec() / windowSec) * windowSec;
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits(bucket,window_start,count) VALUES(?,?,1) " +
    "ON CONFLICT(bucket,window_start) DO UPDATE SET count=count+1 RETURNING count"
  ).bind(bucket, w).first();
  return row.count <= limit;
}
async function rateCount(env, bucket, windowSec = 3600) {
  const w = Math.floor(nowSec() / windowSec) * windowSec;
  const row = await env.DB.prepare(
    "SELECT count FROM rate_limits WHERE bucket=? AND window_start=?"
  ).bind(bucket, w).first();
  return row?.count ?? 0;
}
async function audit(env, userId, action, detail = "") {
  await env.DB.prepare("INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)")
    .bind(userId, action, String(detail).slice(0, 200), nowSec()).run();
}
async function createSession(env, userId) {
  const token = randomToken(32);
  await env.DB.prepare(
    "INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)"
  ).bind(await sha256Hex(token), userId, nowSec(), nowSec() + SESSION_DAYS * 86400).run();
  return token;
}
async function requireUser(req, env) {
  const auth = req.headers.get("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return null;
  const row = await env.DB.prepare(
    "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id " +
    "WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.deleted_at IS NULL"
  ).bind(await sha256Hex(auth.slice(7)), nowSec()).first();
  return row ?? null;
}
async function entitlement(env, userId) {
  return env.DB.prepare("SELECT * FROM entitlements WHERE user_id=?").bind(userId).first();
}
function mePayload(user, ent) {
  return { accountId: user.id, email: user.email, emailMasked: maskEmail(user.email), emailVerified: !!user.email_verified_at,
    ...premiumStatus(ent) };
}

// Email transaksional: Resend (domain terverifikasi) atau Brevo
// (single sender terverifikasi, tanpa domain sendiri). Hanya bila
// secret owner terisi; tanpa itu token tidak bocor ke respons
// (kecuali ALLOW_DEV_TOKENS=1 di uji lokal, jangan di produksi).
function parseMailFrom(value) {
  const m = /^\s*(.*?)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>\s*$/.exec(value ?? "");
  if (m) return { name: m[1] || "Nodvane", email: m[2] };
  const bare = String(value ?? "").trim();
  return /^[^<>\s]+@[^<>\s]+$/.test(bare) ? { name: "Nodvane", email: bare } : null;
}
async function sendEmailToken(env, email, purpose, token) {
  if (env.ALLOW_DEV_TOKENS === "1") return { devToken: token };
  if (!env.MAIL_FROM || (!env.RESEND_API_KEY && !env.BREVO_API_KEY)) return null;
  const subject = purpose === "verify" ? "Verifikasi email Nodvane" : "Reset password Nodvane";
  const text = `Kode Nodvane: ${token}\nBerlaku 1 jam. Abaikan bila bukan kamu.`;
  try {
    if (env.BREVO_API_KEY) {
      const sender = parseMailFrom(env.MAIL_FROM);
      if (!sender) return { failed: true };
      const res = await fetchWithTimeout(env, "https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: { "api-key": env.BREVO_API_KEY, "content-type": "application/json",
          accept: "application/json" },
        body: JSON.stringify({ sender, to: [{ email }], subject, textContent: text }),
      });
      return res.ok ? {} : { failed: true };
    }
    const res = await fetchWithTimeout(env, "https://api.resend.com/emails", {
      method: "POST",
      headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [email], subject, text }),
    });
    return res.ok ? {} : { failed: true };
  } catch { return { failed: true }; }
}
async function issueEmailToken(env, user, purpose) {
  // Token baru membatalkan token lama tujuan sama: kode lama di
  // email sebelumnya tidak boleh tetap hidup.
  await env.DB.prepare(
    "UPDATE email_tokens SET used_at=? WHERE user_id=? AND purpose=? AND used_at IS NULL"
  ).bind(nowSec(), user.id, purpose).run();
  const token = randomToken(24);
  await env.DB.prepare(
    "INSERT INTO email_tokens(token_hash,user_id,purpose,expires_at) VALUES(?,?,?,?)"
  ).bind(await sha256Hex(token), user.id, purpose, nowSec() + 3600).run();
  return sendEmailToken(env, user.email, purpose, token);
}
function emailDelivery(env, sent) {
  if (sent?.devToken || (sent && !sent.failed)) return "queued";
  return authConfig(env).email ? "failed" : "not_configured";
}

async function register(req, env) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || !validNewPassword(b?.password))
    return err(400, "email/password tidak valid");
  if (!(await rateLimit(env, `register:${email}`, 5))) return err(429, "terlalu sering");
  // Jangan membuat akun yang tidak akan pernah bisa diverifikasi.
  if (!authConfig(env).email && env.ALLOW_DEV_TOKENS !== "1")
    return err(501, "email belum dikonfigurasi");
  const existing = await env.DB.prepare(
    "SELECT id,email,email_verified_at FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
  if (existing && !existing.email_verified_at) {
    // Pre-hijack: siapa pun bisa mendaftar ulang email orang lain
    // sebelum pemilik memverifikasi. Password TIDAK boleh ditimpa;
    // hanya kode verifikasi baru dikirim ke pemilik email. Pemilik
    // yang lupa password awal: verifikasi dulu, lalu request-reset.
    const sent = await issueEmailToken(env, existing, "verify");
    return json({ ok: true, emailDelivery: emailDelivery(env, sent),
      ...(sent?.devToken ? { devToken: sent.devToken } : {}) }, 202);
  }
  // Jawaban sama untuk email terverifikasi: jangan jadi oracle akun.
  if (existing) return json({ ok: true, emailDelivery: "queued" }, 202);
  const user = { id: randomId(), email };
  await env.DB.prepare(
    "INSERT INTO users(id,email,password_hash,created_at) VALUES(?,?,?,?)"
  ).bind(user.id, email, await hashPassword(b.password), nowSec()).run();
  const sent = await issueEmailToken(env, user, "verify");
  await audit(env, user.id, "register");
  return json({ ok: true, emailDelivery: emailDelivery(env, sent),
    ...(sent?.devToken ? { devToken: sent.devToken } : {}) }, 202);
}

async function consumeEmailToken(env, token, purpose) {
  if (typeof token !== "string" || token.length < 16 || token.length > 128) return null;
  const hash = await sha256Hex(token);
  const row = await env.DB.prepare(
    "SELECT * FROM email_tokens WHERE token_hash=? AND purpose=? AND used_at IS NULL AND expires_at>?"
  ).bind(hash, purpose, nowSec()).first();
  if (!row) return null;
  await env.DB.prepare("UPDATE email_tokens SET used_at=? WHERE token_hash=?")
    .bind(nowSec(), hash).run();
  return row.user_id;
}

async function login(req, env) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || typeof b?.password !== "string" || b.password.length > PASSWORD_MAX_LENGTH)
    return err(400, "tidak valid");
  if (!(await rateLimit(env, `login:${email}`, 10))) return err(429, "terlalu sering");
  const user = await env.DB.prepare(
    "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
  if (!user?.password_hash || !(await verifyPassword(b.password, user.password_hash)))
    return err(401, "email atau password salah");
  if (!user.email_verified_at) return err(403, "email belum diverifikasi");
  const token = await createSession(env, user.id);
  await audit(env, user.id, "login_email");
  return json({ token, ...mePayload(user, await entitlement(env, user.id)) });
}

// Verifikasi ID token Google RS256 terhadap JWKS Google. aud wajib
// GOOGLE_CLIENT_ID owner; tanpa itu endpoint tertutup.
let jwksCache = { at: 0, keys: [] };
async function googleLogin(req, env) {
  if (!env.GOOGLE_CLIENT_ID) return err(501, "google belum dikonfigurasi");
  const b = await bodyJson(req);
  if (typeof b?.idToken !== "string" || b.idToken.length > 8192)
    return err(400, "token tidak valid");
  const parts = b.idToken.split(".");
  if (parts.length !== 3) return err(400, "token tidak valid");
  const dec = (s) => JSON.parse(new TextDecoder().decode(base64UrlDecode(s)));
  let header, payload;
  try { header = dec(parts[0]); payload = dec(parts[1]); } catch { return err(400, "token tidak valid"); }
  if (header.alg !== "RS256" || payload.aud !== env.GOOGLE_CLIENT_ID ||
      !["accounts.google.com", "https://accounts.google.com"].includes(payload.iss) ||
      payload.exp <= nowSec() || payload.email_verified !== true) return err(401, "token ditolak");
  // kid tak dikenal pada cache segar = rotasi kunci Google: refresh
  // JWKS SEKALI lalu cari lagi. Fetch timeout -> 502 jujur.
  const fetchJwks = async () => {
    try {
      const r = await fetchWithTimeout(env, "https://www.googleapis.com/oauth2/v3/certs");
      if (!r.ok) return false;
      const data = await r.json();
      if (!Array.isArray(data?.keys)) return false;
      jwksCache = { at: Date.now(), keys: data.keys.slice(0, 32) };
      return true;
    } catch { return false; }
  };
  let refreshed = false;
  if (Date.now() - jwksCache.at > 3600e3) {
    if (!(await fetchJwks())) return err(502, "jwks google gagal");
    refreshed = true;
  }
  let jwk = jwksCache.keys.find((k) => k.kid === header.kid);
  if (!jwk && !refreshed) {
    if (!(await fetchJwks())) return err(502, "jwks google gagal");
    jwk = jwksCache.keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) return err(401, "kunci google tidak dikenal");
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("jwk", jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key,
      base64UrlDecode(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  } catch { return err(401, "tanda tangan google tidak valid"); }
  if (!ok) return err(401, "tanda tangan google tidak valid");
  const email = normalizeEmail(payload.email);
  if (!email || !payload.sub) return err(401, "token ditolak");
  let ident = await env.DB.prepare(
    "SELECT user_id FROM identities WHERE provider='google' AND subject=?").bind(payload.sub).first();
  let user;
  if (ident) {
    user = await env.DB.prepare("SELECT * FROM users WHERE id=? AND deleted_at IS NULL")
      .bind(ident.user_id).first();
    if (!user) return err(401, "akun tidak aktif");
  } else {
    // Penautan hanya ke akun email yang SUDAH terverifikasi. Akun
    // email belum terverifikasi tidak digabung diam-diam.
    user = await env.DB.prepare("SELECT * FROM users WHERE email=? AND deleted_at IS NULL")
      .bind(email).first();
    if (user && !user.email_verified_at) return err(409, "email terdaftar belum terverifikasi");
    if (!user) {
      user = { id: randomId(), email, email_verified_at: nowSec() };
      await env.DB.prepare(
        "INSERT INTO users(id,email,email_verified_at,created_at) VALUES(?,?,?,?)"
      ).bind(user.id, email, nowSec(), nowSec()).run();
    }
    await env.DB.prepare(
      "INSERT INTO identities(provider,subject,user_id,created_at) VALUES('google',?,?,?)"
    ).bind(payload.sub, user.id, nowSec()).run();
  }
  const token = await createSession(env, user.id);
  await audit(env, user.id, "login_google");
  return json({ token, ...mePayload(user, await entitlement(env, user.id)) });
}

async function checkout(req, env, user) {
  const b = await bodyJson(req);
  const plan = Object.hasOwn(PLANS, b?.plan) ? PLANS[b.plan] : null;
  if (!plan) return err(400, "plan tidak dikenal");
  if (!user.email_verified_at) return err(403, "email belum diverifikasi");
  const base = planConfig(env, plan.id).url;
  // Hanya syarat plan ini: plan lain belum terkonfigurasi tidak
  // memblokir plan yang sudah siap.
  if (!planCheckoutReady(env, plan.id) || !base)
    return err(501, "pembayaran belum dikonfigurasi");
  const currentEnt = await entitlement(env, user.id);
  // Permanen aktif: checkout plan apa pun dobel bayar, blokir.
  if (currentEnt?.plan === "permanent" && !currentEnt.revoked_at)
    return err(409, "Premium permanen sudah aktif");
  // Order pending segar plan ini dipakai ulang untuk KEDUA plan,
  // bukan order kedua yang bisa ikut terbayar (dobel bayar).
  // Pending kedaluwarsa/harga snapshot beda ditutup, order baru.
  const pending = await env.DB.prepare(
    "SELECT * FROM orders WHERE user_id=? AND plan=? AND status='pending' " +
    "ORDER BY created_at DESC LIMIT 1").bind(user.id, plan.id).first();
  if (pending && nowSec() - pending.created_at <= ORDER_PENDING_TTL_SEC &&
      pending.price_idr === plan.priceIdr) {
    const url = new URL(base);
    url.searchParams.set("utm_source", "nodvane");
    url.searchParams.set("utm_content", pending.id);
    return json({ orderId: pending.id, plan: plan.id, priceIdr: pending.price_idr,
      checkoutUrl: url.toString(), reused: true });
  }
  if (pending) await env.DB.prepare(
    "UPDATE orders SET status='expired' WHERE id=? AND status='pending'")
    .bind(pending.id).run();
  if (!(await rateLimit(env, `checkout:${user.id}`, 20))) return err(429, "terlalu sering");
  const orderId = randomToken(18);
  try {
    await env.DB.prepare(
      "INSERT INTO orders(id,user_id,plan,price_idr,created_at) VALUES(?,?,?,?,?)"
    ).bind(orderId, user.id, plan.id, plan.priceIdr, nowSec()).run();
  } catch {
    // Race dua checkout bersamaan: unique pending menang satu,
    // yang kalah memakai order pemenang, bukan order kedua.
    const winner = await env.DB.prepare(
      "SELECT * FROM orders WHERE user_id=? AND plan=? AND status='pending' " +
      "ORDER BY created_at DESC LIMIT 1").bind(user.id, plan.id).first();
    if (!winner) throw new HttpError(500, "checkout gagal");
    const url = new URL(base);
    url.searchParams.set("utm_source", "nodvane");
    url.searchParams.set("utm_content", winner.id);
    return json({ orderId: winner.id, plan: plan.id, priceIdr: winner.price_idr,
      checkoutUrl: url.toString(), reused: true });
  }
  const url = new URL(base);
  url.searchParams.set("utm_source", "nodvane");
  url.searchParams.set("utm_content", orderId);
  await audit(env, user.id, "checkout_create", plan.id);
  return json({ orderId, plan: plan.id, priceIdr: plan.priceIdr, checkoutUrl: url.toString() });
}

// Body webhook dibaca longgar: JSON, form-urlencoded, atau kosong.
// Ping Test URL Lynk tidak membawa X-Lynk-Signature dan bentuk
// payload-nya tidak didokumentasikan FAQ resmi (hanya wajib balas
// 200), jadi ping dikenali dari event test ATAU ketiadaan total
// field pembayaran + signature. Ping tidak mengubah apa pun.
// Event pembayaran tetap wajib field lengkap + signature resmi.
async function webhookBody(req) {
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (declared > WEBHOOK_BODY_MAX_BYTES) throw new HttpError(413, "body terlalu besar");
  const text = await req.text().catch(() => "");
  if (new TextEncoder().encode(text).length > WEBHOOK_BODY_MAX_BYTES)
    throw new HttpError(413, "body terlalu besar");
  const meta = { bodyChars: text.length, parse: "empty" };
  if (!text.trim()) return { body: {}, meta, raw: text };
  try {
    const v = JSON.parse(text);
    meta.parse = v && typeof v === "object" ? "json" : "json-nonobject";
    return { body: v && typeof v === "object" ? v : {}, meta, raw: text };
  } catch {
    meta.parse = "form";
    return { body: Object.fromEntries(new URLSearchParams(text)), meta, raw: text };
  }
}
const LYNK_TEST_EVENTS = new Set(
  ["test_event", "test", "ping", "test.ping", "webhook.test", "webhook_test"]);

// Diagnostik webhook: bentuk payload saja (nama field/tipe/panjang,
// kehadiran field, panjang signature) — nilai payload, email,
// token, dan signature tidak pernah dicatat. Masuk console log
// (Workers Logs) + audit_log D1 (action lynk_webhook_diag,
// dibatasi 120/jam supaya endpoint publik tidak mengisi DB).
// Kegagalan pencatatan tidak boleh menggagalkan webhook.
async function logWebhookDiag(env, diag) {
  try { console.log(JSON.stringify({ tag: "lynk_webhook_diag", ...diag })); } catch {}
  try {
    if (await rateLimit(env, "lynk-diag", 120))
      await env.DB.prepare(
        "INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(NULL,?,?,?)"
      ).bind("lynk_webhook_diag", JSON.stringify(diag).slice(0, 1800), nowSec()).run();
  } catch {}
}

async function lynkWebhook(req, env) {
  const { body, meta, raw } = await webhookBody(req);
  const p = parseLynkWebhook(body);
  const given = (req.headers.get("x-lynk-signature") ?? "").trim();
  const givenV2 = (req.headers.get("x-lynk-signature-v2") ?? "").trim();
  const timestamp = (req.headers.get("x-lynk-timestamp") ?? "").trim();
  const diag = {
    method: req.method,
    contentType: (req.headers.get("content-type") ?? "").split(";")[0].trim().slice(0, 80) || null,
    headerNames: [...req.headers.keys()].map((h) => h.toLowerCase()).sort().slice(0, 32),
    ...meta,
    event: safeEventName(p.event),
    fields: {
      messageId: p.messageId == null ? null : typeof p.messageId,
      refId: p.refId == null ? null : typeof p.refId,
      grandTotal: p.grandTotal == null ? null : typeof p.grandTotal,
      blockId: p.blockId != null, orderToken: p.orderToken != null,
      customerPay: p.customerPay == null ? null : typeof p.customerPay,
    },
    signaturePresent: !!given, signatureLength: given.length,
    signatureV2Present: !!givenV2, signatureV2Length: givenV2.length,
    timestampPresent: !!timestamp,
    merchantConfigured: !!env.LYNK_MERCHANT_KEY,
    shape: payloadShape(body).slice(0, 1200),
  };
  const reply = async (outcome, response) => {
    await logWebhookDiag(env, { outcome, status: response.status, ...diag });
    return response;
  };
  const isPayment = typeof p.event === "string" && p.event.startsWith("payment.");
  const hasPaymentFields = p.messageId != null || p.refId != null || p.grandTotal != null;
  if (LYNK_TEST_EVENTS.has(p.event) || (!isPayment && !hasPaymentFields && !given && !givenV2))
    return reply("test", json({ ok: true, test: true }));
  if (!env.LYNK_MERCHANT_KEY)
    return reply("not_configured", err(501, "webhook belum dikonfigurasi"));
  if (!p.messageId || !p.refId || p.grandTotal == null)
    return reply("missing_fields",
      json({ error: "field webhook kurang", diag: { event: diag.event, fields: diag.fields, shape: diag.shape } }, 400));
  // V2 resmi: HMAC timestamp+newline+raw body, toleransi 5 menit.
  // Bila header v2 hadir wajib lolos v2 (tanpa fallback downgrade
  // ke v1). V1 hanya untuk delivery lama tanpa header v2.
  let signatureVersion = null;
  if (givenV2 || timestamp) {
    if (!(await verifyLynkSignatureV2(timestamp, raw, givenV2, env.LYNK_MERCHANT_KEY)))
      return reply("bad_signature_v2", err(401, "tanda tangan tidak valid"));
    signatureVersion = "v2";
  } else {
    const expected = await lynkSignature(p.grandTotal, p.refId, p.messageId, env.LYNK_MERCHANT_KEY);
    if (!timingSafeEqual(expected, given.toLowerCase()))
      return reply("bad_signature", err(401, "tanda tangan tidak valid"));
    signatureVersion = "v1";
  }
  diag.signatureVersion = signatureVersion;
  // Sample Test URL: payment.received bertanda TEST, signed seperti
  // asli. Jawab 200 sesudah signature lolos, jangan fulfil.
  if (p.messageTitle === "TEST Webhook POST")
    return reply("test_signed", json({ ok: true, test: true }));
  if (p.event !== "payment.received" && p.event !== "payment.expired")
    return reply("ignored", json({ ok: true, ignored: p.event }));
  // Event rejected BUKAN duplicate permanen: delivery ulang dengan
  // payload/konfigurasi yang sudah benar diproses lagi. Applied /
  // duplicate tetap duplicate, aktivasi tidak pernah dua kali
  // (gerbang status order paid di bawah).
  const seen = await env.DB.prepare("SELECT result FROM payment_events WHERE message_id=?")
    .bind(String(p.messageId)).first();
  if (seen && seen.result !== "rejected")
    return reply("duplicate", json({ ok: true, duplicate: true }));
  const order = p.orderToken
    ? await env.DB.prepare("SELECT * FROM orders WHERE id=?").bind(p.orderToken).first() : null;
  const record = (result) => env.DB.prepare(
    "INSERT INTO payment_events(message_id,order_id,event,result,received_at) VALUES(?,?,?,?,?) " +
    "ON CONFLICT(message_id) DO UPDATE SET order_id=excluded.order_id,event=excluded.event," +
    "result=excluded.result,received_at=excluded.received_at"
  ).bind(String(p.messageId), order?.id ?? null, p.event, result, nowSec()).run();
  if (!order) { await record("rejected"); return reply("rejected_order", err(422, "order tidak dikenal")); }
  if (p.event === "payment.expired") {
    await env.DB.prepare("UPDATE orders SET status='expired' WHERE id=? AND status='pending'")
      .bind(order.id).run();
    await record("applied");
    return reply("expired_applied", json({ ok: true }));
  }
  // Fail-closed: hanya order pending segar milik user aktif yang
  // bisa diaktifkan. Paid = duplicate, refunded/expired/status tak
  // dikenal/user terhapus = ditolak, tidak menghidupkan apa pun.
  if (order.status === "paid") { await record("duplicate"); return reply("duplicate", json({ ok: true, duplicate: true })); }
  if (order.status === "refunded") { await record("rejected"); return reply("rejected_refunded", err(422, "order sudah refund")); }
  if (order.status === "expired") { await record("rejected"); return reply("rejected_expired", err(422, "order kedaluwarsa")); }
  if (order.status !== "pending") { await record("rejected"); return reply("rejected_status", err(422, "status order tidak dikenal")); }
  if (nowSec() - order.created_at > ORDER_PENDING_TTL_SEC) {
    await env.DB.prepare("UPDATE orders SET status='expired' WHERE id=? AND status='pending'").bind(order.id).run();
    await record("rejected"); return reply("rejected_expired", err(422, "order kedaluwarsa"));
  }
  const owner = await env.DB.prepare(
    "SELECT id FROM users WHERE id=? AND deleted_at IS NULL").bind(order.user_id).first();
  if (!owner) { await record("rejected"); return reply("rejected_user_deleted", err(422, "akun tidak aktif")); }
  // Jumlah: grandTotal bisa memuat fee; customerPay/grandTotal di
  // bawah harga snapshot atau bukan angka wajib ditolak. Block id
  // wajib hadir DAN cocok bila block plan terkonfigurasi.
  // TES Rp1 SEMENTARA (1 Jan 2027): env LYNK_TEST_MIN_AMOUNT_IDR
  // menurunkan batas minimum nominal HANYA plan monthly selama tes
  // pembayaran harga terendah Lynk. Signature, block, dan order
  // token tetap wajib persis. Tanpa env / nilai tidak valid /
  // nilai >= harga snapshot: perilaku normal (tolak di bawah
  // harga snapshot). Plan permanen tidak pernah ikut longgar.
  // WAJIB dicabut dari wrangler.toml + dashboard sesudah tes work,
  // bersamaan harga produk bulanan kembali Rp9.000.
  const testMin = Number(env.LYNK_TEST_MIN_AMOUNT_IDR);
  const minAmount = order.plan === "monthly" &&
      Number.isInteger(testMin) && testMin >= 1 && testMin < order.price_idr
    ? testMin : order.price_idr;
  const expectedBlock = planConfig(env, order.plan).block;
  // Satuan nominal Lynk = rupiah utuh (dokumentasi Open API:
  // "amount is always in whole rupiah", contoh 350000). Payload
  // nyata 1 Jan 2027 customerPay=1000 untuk pembayaran tes =
  // Rp1.000 terbayar, bukan milli-rupiah; tidak ada normalisasi
  // bagi 1000. Di bawah harga snapshot tetap ditolak normal.
  const amount = Number(p.customerPay ?? p.grandTotal);
  if (!Number.isFinite(amount) || amount < minAmount) {
    await record("rejected");
    return reply("rejected_amount", err(422, "jumlah tidak cocok"));
  }
  const blockCandidates = Array.isArray(p.blockIds) && p.blockIds.length
    ? p.blockIds : [String(p.blockId ?? "").trim()].filter(Boolean);
  if (!expectedBlock || !blockCandidates.includes(expectedBlock)) {
    await record("rejected");
    return reply("rejected_block", err(422, "produk tidak cocok"));
  }
  const paidAt = nowSec();
  const duplicateEntitlement = (await entitlement(env, order.user_id))?.plan === "permanent";
  await env.DB.batch([
    env.DB.prepare("UPDATE orders SET status='paid',lynk_ref_id=?,paid_at=? WHERE id=? AND status='pending'")
      .bind(String(p.refId), paidAt, order.id),
    // Entitlement hanya bila transisi order benar-benar terjadi
    // (race expired-vs-received tidak bocor), stacking di SQL agar
    // dua monthly bersamaan tidak saling menimpa.
    env.DB.prepare(
      "INSERT INTO entitlements(user_id,plan,premium_until,revoked_at,revoke_reason,updated_at) " +
      "SELECT ?,?,?,NULL,NULL,? WHERE EXISTS(SELECT 1 FROM orders WHERE id=? AND status='paid' AND lynk_ref_id=?) " +
      "ON CONFLICT(user_id) DO UPDATE SET " +
      "plan=CASE WHEN entitlements.plan='permanent' AND entitlements.revoked_at IS NULL THEN 'permanent' ELSE excluded.plan END," +
      "premium_until=CASE WHEN entitlements.plan='permanent' AND entitlements.revoked_at IS NULL THEN NULL " +
      "WHEN excluded.plan='permanent' THEN NULL " +
      "WHEN entitlements.plan='monthly' AND entitlements.revoked_at IS NULL AND entitlements.premium_until>? " +
      "THEN entitlements.premium_until+2592000 ELSE excluded.premium_until END," +
      "revoked_at=NULL,revoke_reason=NULL,updated_at=excluded.updated_at"
    ).bind(order.user_id, order.plan,
      order.plan === "permanent" ? null : paidAt + 2592000, paidAt,
      order.id, String(p.refId), paidAt),
    env.DB.prepare(
      "INSERT INTO payment_events(message_id,order_id,event,result,received_at) VALUES(?,?,?,?,?) " +
      "ON CONFLICT(message_id) DO UPDATE SET order_id=excluded.order_id,event=excluded.event," +
      "result=excluded.result,received_at=excluded.received_at"
    ).bind(String(p.messageId), order.id, p.event, "applied", nowSec()),
  ]);
  const after = await env.DB.prepare("SELECT status,lynk_ref_id FROM orders WHERE id=?")
    .bind(order.id).first();
  if (after?.status !== "paid" || after.lynk_ref_id !== String(p.refId)) {
    await record("rejected");
    return reply("rejected_race", err(422, "order tidak lagi pending"));
  }
  await audit(env, order.user_id,
    duplicateEntitlement && order.plan !== "permanent" ? "premium_duplicate_payment" : "premium_activated",
    // Aktivasi lewat gerbang tes Rp1 ditandai di audit supaya
    // tidak tertukar pembayaran harga normal.
    amount < order.price_idr ? `${order.plan} lynk-test-min` : order.plan);
  return reply("applied", json({ ok: true,
    ...(duplicateEntitlement && order.plan !== "permanent" ? { duplicateEntitlement: true } : {}) }));
}

// Sync sesi otomatis v2 (keputusan Limes 1 Jan 2027): multi-akun,
// tanpa tombol, tanpa passphrase. Per akun Nodvane hanya status
// Gratis/Premium + satu sesi Muse tertaut (linkId). Server
// mengenkripsi payload AES-256-GCM (secret SYNC_ENCRYPTION_KEY,
// AAD user_id) dan hanya menyimpan ciphertext + metadata
// {v:2,cipher,linkId,nonce}. BUKAN end-to-end: operator pemegang
// secret + DB teknis bisa membuka isi sesi (THREAT-MODEL.md).
// Aturan tautan: akun kosong PUT pertama simpan v1; linkId sama
// update + version naik; linkId beda 409 blob utuh; blob legacy
// passphrase 409 sampai DELETE eksplisit. Secret hilang/invalid:
// 503, plaintext tidak pernah disimpan sebagai gantinya.
// expectedVersion (body) / If-Match (header): penjaga anti-rollback
// replay. Client baru wajib mengirim versi blob terakhir yang ia
// lihat (dari GET/PUT sebelumnya; 0 = belum ada blob); mismatch
// 409 dan blob utuh, payload lama tidak menimpa versi baru.
// TRANSISI jujur: app 0.8.27 terbit belum mengirimnya, jadi field
// absen masih diterima mode legacy last-write-wins (tercatat audit
// legacy-no-version) supaya sync otomatis app lama tidak rusak
// total. Penegakan penuh berlaku begitu app mengirim expectedVersion;
// selama transisi replay oleh pemegang token sah app lama masih
// mungkin (risiko token curian memang di luar penjaga ini).
function parseExpectedVersion(req, b) {
  let raw = b?.expectedVersion;
  const ifMatch = (req.headers.get("if-match") ?? "").trim()
    .replace(/^W\//, "").replace(/^"|"$/g, "");
  if (ifMatch) {
    const n = Number(ifMatch);
    if (raw !== undefined && Number(raw) !== n) return { error: true };
    raw = n;
  }
  if (raw === undefined || raw === null) return { value: null };
  if (!Number.isInteger(raw) || raw < 0 || raw > 1e9) return { error: true };
  return { value: raw };
}

async function syncPut(req, env, user) {
  // Rate limit SEBELUM parse body besar: banjir PUT tidak memaksa
  // server membaca/mengurai payload ~1 MiB berulang kali.
  if (!(await rateLimit(env, `sync-put:${user.id}`, 60))) return err(429, "terlalu sering");
  const b = await bodyJson(req, SYNC_BODY_MAX_BYTES);
  if (!validSyncLinkId(b?.linkId)) return err(400, "linkId tidak valid");
  const payloadErr = validateSyncPayload(b?.payload, user.id);
  if (payloadErr) return err(400, payloadErr);
  const payloadBytes = new TextEncoder().encode(b.payload).length;
  if (payloadBytes > SYNC_PAYLOAD_MAX_BYTES) return err(413, "payload terlalu besar");
  const expected = parseExpectedVersion(req, b);
  if (expected.error) return err(400, "expectedVersion tidak valid");
  const key = parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY);
  // CAS versi atomik di SQL (blob_version=excluded-1) sekaligus
  // mengikat AAD user+link+versi tulisan ini. Mode legacy yang
  // kalah race link sama mencoba lagi dengan versi segar;
  // mode expectedVersion kalah race = 409, bukan retry diam-diam.
  for (let attempt = 0; attempt < 3; attempt++) {
    const existing = await env.DB.prepare(
      "SELECT ciphertext,metadata,blob_version FROM sync_blobs WHERE user_id=?")
      .bind(user.id).first();
    if (existing) {
      const cls = classifySyncMetadata(existing.metadata);
      if (cls.kind === "legacy") {
        await audit(env, user.id, "sync_put_conflict", "legacy");
        return err(409, "sesi lama, taut ulang");
      }
      if (cls.linkId !== b.linkId) {
        await audit(env, user.id, "sync_put_conflict", "link-beda");
        return err(409, "sesi sudah tertaut");
      }
    } else {
      // Tombstone menahan resurrection: linkId yang sudah dihapus
      // eksplisit tidak hidup lagi lewat replay PUT lama; taut
      // ulang hanya linkId baru.
      const tomb = await env.DB.prepare(
        "SELECT link_id FROM sync_tombstones WHERE user_id=?").bind(user.id).first();
      if (tomb?.link_id && tomb.link_id === b.linkId) {
        await audit(env, user.id, "sync_put_conflict", "tombstone-link-lama");
        return err(409, "sesi sudah dihapus, taut ulang");
      }
    }
    const currentVersion = existing?.blob_version ?? 0;
    // P0 Alger: save kosong otomatis tidak menimpa save berisi.
    // Pengosongan hanya explicitEmpty (set kosong akun kedua /
    // purge) atau DELETE Hapus tautan eksplisit.
    if (existing && b.explicitEmpty !== true) {
      let incomingAccounts = null;
      try { incomingAccounts = JSON.parse(b.payload).accounts?.length; } catch {}
      let existingAccounts = null;
      try { existingAccounts = JSON.parse(existing.metadata).accounts; } catch {}
      if (incomingAccounts === 0 && (existingAccounts === undefined || existingAccounts === null || existingAccounts > 0)) {
        await audit(env, user.id, "sync_put_conflict", "kosong-menimpa-berisi");
        return err(409, "sesi kosong tidak menimpa sesi berisi");
      }
    }
    if (expected.value !== null && expected.value !== currentVersion) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      return json({ error: "versi sesi berubah", blobVersion: currentVersion }, 409);
    }
    if (!key) return err(503, "sync belum tersedia");
    const nextVersion = currentVersion + 1;
    const { ciphertext, nonce } = await encryptSyncPayload(
      key, user.id, b.payload, syncAad(user.id, b.linkId, nextVersion));
    let accountCount = 0;
    try { accountCount = JSON.parse(b.payload).accounts?.length ?? 0; } catch {}
    const metadata = JSON.stringify(
      { v: 2, cipher: "aes-256-gcm", linkId: b.linkId, nonce, aad: 2, accounts: accountCount });
    const at = nowSec();
    await env.DB.prepare(
      "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) VALUES(?,?,?,?,?) " +
      "ON CONFLICT(user_id) DO UPDATE SET ciphertext=excluded.ciphertext," +
      "metadata=excluded.metadata,blob_version=excluded.blob_version," +
      "updated_at=excluded.updated_at " +
      "WHERE json_extract(sync_blobs.metadata,'$.v')=2 " +
      "AND json_extract(sync_blobs.metadata,'$.linkId')=? " +
      "AND sync_blobs.blob_version=excluded.blob_version-1"
    ).bind(user.id, ciphertext, metadata, nextVersion, at, b.linkId).run();
    const row = await env.DB.prepare(
      "SELECT ciphertext,metadata,blob_version,updated_at FROM sync_blobs WHERE user_id=?")
      .bind(user.id).first();
    if (row && row.ciphertext === ciphertext && row.blob_version === nextVersion) {
      await env.DB.prepare("DELETE FROM sync_tombstones WHERE user_id=?").bind(user.id).run();
      await audit(env, user.id, "sync_put",
        `v${row.blob_version} ${payloadBytes}B` +
        (expected.value === null ? " legacy-no-version" : ""));
      return json({ ok: true, blobVersion: row.blob_version,
        updatedAt: row.updated_at, versionGuard: expected.value !== null });
    }
    // Kalah race: blob pemenang utuh. Mode expected = 409 versi
    // terbaru; mode legacy ulangi dengan keadaan segar (link beda/
    // legacy/tombstone dinilai ulang di putaran berikut).
    if (expected.value !== null) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      return json({ error: "versi sesi berubah",
        blobVersion: row?.blob_version ?? 0 }, 409);
    }
  }
  const row = await env.DB.prepare(
    "SELECT metadata,blob_version FROM sync_blobs WHERE user_id=?").bind(user.id).first();
  const cls = row ? classifySyncMetadata(row.metadata) : { kind: "legacy" };
  await audit(env, user.id, "sync_put_conflict",
    cls.kind === "legacy" ? "legacy" : "link-beda");
  return err(409, cls.kind === "legacy" ? "sesi lama, taut ulang" : "sesi sudah tertaut");
}

async function syncGet(env, user) {
  if (!(await rateLimit(env, `sync-get:${user.id}`, 60))) return err(429, "terlalu sering");
  const blob = await env.DB.prepare("SELECT * FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  if (!blob) {
    const tomb = await env.DB.prepare(
      "SELECT deleted_at FROM sync_tombstones WHERE user_id=?").bind(user.id).first();
    return json({ error: "belum ada sesi tersimpan", exists: false,
      deletedAt: tomb?.deleted_at ?? null }, 404);
  }
  const cls = classifySyncMetadata(blob.metadata);
  if (cls.kind === "legacy")
    return err(410, "sesi lama tidak terbaca, taut ulang");
  const key = parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY);
  if (!key) return err(503, "sync belum tersedia");
  let payload;
  try {
    // Blob aad:2 terikat user+link+versi; blob lama AAD user_id
    // saja tetap terbaca, termigrasi pada PUT berikutnya.
    payload = await decryptSyncPayload(key, user.id, blob.ciphertext, cls.nonce,
      cls.aad === 2 ? syncAad(user.id, cls.linkId, blob.blob_version) : null);
  } catch {
    // Secret berganti/rusak atau ciphertext diubah: sesi tersimpan
    // tidak terbaca, user taut ulang (DELETE lalu PUT). Bukan 500.
    return err(410, "sesi tersimpan tidak terbaca, taut ulang");
  }
  return json({ exists: true, payload, linkId: cls.linkId,
    blobVersion: blob.blob_version, updatedAt: blob.updated_at });
}

// 0.8.53 pola umum: klaim pemilik basis lokal lama hanya sah
// selama save pemilik itu masih ada di server. Database kosong /
// akun pemilik terhapus = klaim usang, email pertama mana pun
// menerima basis lokal. Save pemilik masih ada = basis miliknya,
// email lain tidak menerima salinan (anti bocor). Jawaban hanya
// boolean, tanpa isi/email; owner boleh full atau tersamar
// (huruf pertama+domain, fail-safe: cocok longgar = dianggap ada).
async function syncOwnerCheck(req, env, user) {
  if (!(await rateLimit(env, `sync-owner-check:${user.id}`, 10)))
    return err(429, "terlalu sering");
  const b = await bodyJson(req, 4096);
  const owner = normalizeEmail(b?.owner);
  const m = owner.match(/^([^@*])[^@]*@([^@]+)$/);
  if (!m) return err(400, "owner tidak valid");
  const masked = owner.includes("*");
  // Oracle guard: akun sendiri tidak dibedakan, boolean saja.
  if (!masked && owner === user.email) return json({ ownerSaveExists: false }, 200, NO_STORE);
  const row = masked
    ? await env.DB.prepare(
        "SELECT u.id FROM users u JOIN sync_blobs b ON b.user_id=u.id " +
        "WHERE u.deleted_at IS NULL AND u.id<>? AND substr(u.email,1,1)=? " +
        "AND substr(u.email,instr(u.email,'@')+1)=? LIMIT 1")
      .bind(user.id, m[1], m[2]).first()
    : await env.DB.prepare(
        "SELECT u.id FROM users u JOIN sync_blobs b ON b.user_id=u.id " +
        "WHERE u.deleted_at IS NULL AND u.id<>? AND u.email=? LIMIT 1")
      .bind(user.id, owner).first();
  return json({ ownerSaveExists: Boolean(row) }, 200, NO_STORE);
}

async function handle(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "OPTIONS") return corsPreflight(req);
      if (path === "/health")
        return json({ ok: true, service: "nodvane-account", deployed: true }, 200, NO_STORE);
      if (req.method === "GET" && path === "/auth/config")
        return json(authConfig(env), 200, NO_STORE);
      if (req.method === "POST" && path === "/auth/register") return await register(req, env);
      if (req.method === "POST" && path === "/auth/login") return await login(req, env);
      if (req.method === "POST" && path === "/auth/google") return await googleLogin(req, env);
      if (path === "/webhooks/lynk" && (req.method === "POST" || req.method === "GET"))
        return req.method === "GET" ? json({ ok: true, test: true }) : await lynkWebhook(req, env);
      if (req.method === "POST" && path === "/auth/verify-email") {
        const b = await bodyJson(req);
        const userId = await consumeEmailToken(env, b?.token, "verify");
        if (!userId) return err(400, "token tidak valid");
        await env.DB.prepare("UPDATE users SET email_verified_at=? WHERE id=?")
          .bind(nowSec(), userId).run();
        return json({ ok: true });
      }
      if (req.method === "POST" && path === "/auth/request-reset") {
        const b = await bodyJson(req);
        const email = normalizeEmail(b?.email);
        const user = email && await env.DB.prepare(
          "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
        if (!authConfig(env).email && env.ALLOW_DEV_TOKENS !== "1")
          return err(501, "email belum dikonfigurasi");
        let sent = null;
        if (user && await rateLimit(env, `reset:${email}`, 5)) sent = await issueEmailToken(env, user, "reset");
        return json({ ok: true, emailDelivery: "queued",
          ...(sent?.devToken ? { devToken: sent.devToken } : {}) }, 202);
      }
      if (req.method === "POST" && path === "/auth/reset") {
        const b = await bodyJson(req);
        if (!validNewPassword(b?.password))
          return err(400, "password tidak valid");
        const userId = await consumeEmailToken(env, b?.token, "reset");
        if (!userId) return err(400, "token tidak valid");
        // Reset password login tidak menyentuh sesi sync tersimpan.
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?")
            .bind(await hashPassword(b.password), userId),
          env.DB.prepare("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL")
            .bind(nowSec(), userId),
        ]);
        await audit(env, userId, "password_reset");
        return json({ ok: true });
      }
      // Refund/chargeback: Lynk resmi hanya mendokumentasikan
      // payment.received/expired, jadi pencabutan manual owner.
      if (req.method === "POST" && path === "/admin/premium/revoke") {
        // Rate limit: 20 token salah/jam per IP mengunci endpoint
        // untuk IP itu sisa jam; panggilan admin sah maks 60/jam.
        const ip = req.headers.get("cf-connecting-ip") ?? "unknown";
        if ((await rateCount(env, `admin-fail:${ip}`)) >= 20)
          return err(429, "terlalu sering");
        if (!env.ADMIN_TOKEN || !timingSafeEqual(
          req.headers.get("x-admin-token") ?? "", env.ADMIN_TOKEN)) {
          await rateLimit(env, `admin-fail:${ip}`, Number.MAX_SAFE_INTEGER);
          return err(401, "ditolak");
        }
        if (!(await rateLimit(env, "admin-revoke", 60))) return err(429, "terlalu sering");
        const b = await bodyJson(req);
        if (typeof b?.orderId !== "string" || !b.orderId || b.orderId.length > 128)
          return err(400, "orderId wajib");
        const order = await env.DB.prepare("SELECT * FROM orders WHERE id=?").bind(b.orderId).first();
        if (!order) return err(404, "order tidak dikenal");
        // Uang masuk tanpa fulfilment (expired dibayar telat) yang
        // sudah di-refund manual di Lynk: tandai refunded, entitlement
        // tidak disentuh.
        if (order.status === "expired" ||
            (order.status === "pending" && nowSec() - order.created_at > ORDER_PENDING_TTL_SEC)) {
          await env.DB.prepare("UPDATE orders SET status='refunded' WHERE id=? AND status IN ('expired','pending')")
            .bind(order.id).run();
          await audit(env, order.user_id, "premium_refunded_no_entitlement", order.id);
          return json({ ok: true, alreadyRefunded: false, noEntitlement: true });
        }
        // Hanya order paid yang bisa di-refund. Refunded = idempoten.
        if (order.status !== "paid" && order.status !== "refunded")
          return err(409, "order belum paid");
        const alreadyRefunded = order.status === "refunded";
        if (!alreadyRefunded)
          await env.DB.prepare("UPDATE orders SET status='refunded' WHERE id=? AND status='paid'")
            .bind(order.id).run();
        // Entitlement dihitung ulang dari order paid tersisa:
        // refund satu bulanan tidak mencabut bulanan lain, refund
        // permanen jatuh kembali ke bulanan yang masih paid.
        const paidOrders = await env.DB.prepare(
          "SELECT plan,paid_at,created_at FROM orders WHERE user_id=? AND status='paid' " +
          "ORDER BY COALESCE(paid_at,created_at) ASC").bind(order.user_id).all();
        const next = recomputeEntitlement(paidOrders.results ?? paidOrders);
        const reason = String(b?.reason ?? "refund").slice(0, 100);
        await env.DB.prepare(
          "INSERT INTO entitlements(user_id,plan,premium_until,revoked_at,revoke_reason,updated_at) " +
          "VALUES(?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET plan=excluded.plan," +
          "premium_until=excluded.premium_until,revoked_at=excluded.revoked_at," +
          "revoke_reason=excluded.revoke_reason,updated_at=excluded.updated_at"
        ).bind(order.user_id, next?.plan ?? order.plan, next?.premium_until ?? null,
          next ? null : nowSec(), next ? null : reason, nowSec()).run();
        if (!alreadyRefunded) await audit(env, order.user_id, "premium_revoked", order.id);
        return json({ ok: true, alreadyRefunded,
          ...premiumStatus(next ? { ...next, revoked_at: null } : { revoked_at: nowSec() }) });
      }

      const user = await requireUser(req, env);
      if (!user) return err(401, "belum masuk");
      if (req.method === "GET" && path === "/me")
        return json(mePayload(user, await entitlement(env, user.id)));
      if (req.method === "POST" && path === "/auth/logout") {
        const token = (req.headers.get("authorization") ?? "").slice(7);
        await env.DB.prepare("UPDATE sessions SET revoked_at=? WHERE token_hash=?")
          .bind(nowSec(), await sha256Hex(token)).run();
        return json({ ok: true });
      }
      if (req.method === "POST" && path === "/premium/checkout") return await checkout(req, env, user);
      if (req.method === "GET" && path === "/premium/status")
        return json(premiumStatus(await entitlement(env, user.id)));
      const orderMatch = req.method === "GET" &&
        path.match(/^\/premium\/orders\/([^/]+)$/);
      if (orderMatch) {
        // Hanya order milik sendiri; order orang lain = 404 sama
        // seperti tidak ada (bukan oracle).
        let orderId = orderMatch[1];
        try { orderId = decodeURIComponent(orderId); } catch {}
        const order = orderId.length <= 128 && await env.DB.prepare(
          "SELECT * FROM orders WHERE id=? AND user_id=?").bind(orderId, user.id).first();
        if (!order) return err(404, "order tidak dikenal");
        const { status, reason } = orderStatusReason(order);
        let finalReason = reason;
        if (status === "pending") {
          const last = await env.DB.prepare(
            "SELECT result FROM payment_events WHERE order_id=? ORDER BY received_at DESC LIMIT 1")
            .bind(order.id).first();
          if (last?.result === "rejected") finalReason = "payment_rejected";
        }
        return json({ orderId: order.id, plan: order.plan, priceIdr: order.price_idr,
          status, reason: finalReason, createdAt: order.created_at, paidAt: order.paid_at ?? null },
          200, NO_STORE);
      }
      if (req.method === "POST" && path === "/sync/owner-check") return await syncOwnerCheck(req, env, user);
      if (req.method === "PUT" && path === "/sync/session") return await syncPut(req, env, user);
      if (req.method === "GET" && path === "/sync/session") return await syncGet(env, user);
      if (req.method === "DELETE" && path === "/sync/session") {
        if (!(await rateLimit(env, `sync-delete:${user.id}`, 10)))
          return err(429, "terlalu sering");
        // Tombstone mengingat linkId yang dihapus: replay PUT
        // linkId lama ditolak, taut ulang wajib linkId baru.
        // DELETE ulang tanpa blob tidak menghapus ingatan itu.
        const cur = await env.DB.prepare(
          "SELECT metadata FROM sync_blobs WHERE user_id=?").bind(user.id).first();
        const curCls = cur ? classifySyncMetadata(cur.metadata) : null;
        await env.DB.batch([
          env.DB.prepare("DELETE FROM sync_blobs WHERE user_id=?").bind(user.id),
          env.DB.prepare(
            "INSERT INTO sync_tombstones(user_id,deleted_at,link_id) VALUES(?,?,?) " +
            "ON CONFLICT(user_id) DO UPDATE SET deleted_at=excluded.deleted_at," +
            "link_id=COALESCE(excluded.link_id,sync_tombstones.link_id)"
          ).bind(user.id, nowSec(), curCls?.kind === "v2" ? curCls.linkId : null),
        ]);
        await audit(env, user.id, "sync_deleted");
        return json({ ok: true, deletedAt: nowSec(),
          backupNote: "DB hidup terhapus; cadangan D1 kedaluwarsa maks 7 hari (free)" });
      }
      if (req.method === "DELETE" && path === "/account") {
        if (!(await rateLimit(env, `account-delete:${user.id}`, 5)))
          return err(429, "terlalu sering");
        await env.DB.batch([
          env.DB.prepare("DELETE FROM sync_blobs WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM identities WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM entitlements WHERE user_id=?").bind(user.id),
          env.DB.prepare("UPDATE users SET deleted_at=?,password_hash=NULL,email=? WHERE id=?")
            .bind(nowSec(), `deleted-${user.id}@invalid`, user.id),
        ]);
        await audit(env, user.id, "account_deleted");
        return json({ ok: true });
      }
      return err(404, "tidak dikenal");
    } catch (e) {
      if (e instanceof HttpError) return err(e.status, e.code);
      return err(500, "kesalahan server");
    }
}

export default {
  async fetch(req, env) {
    try { return withCors(req, await handle(req, env)); }
    catch (e) {
      if (e instanceof HttpError) return withCors(req, err(e.status, e.code));
      return withCors(req, err(500, "kesalahan server"));
    }
  },
};
