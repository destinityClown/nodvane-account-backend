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
// signature v2 HMAC atas raw body persis, jadi field salah tebak
// hanya berujung penolakan, bukan aktivasi.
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
      first.block_slug,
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
// linkId bukan rahasia, tapi format lemah/tertebak ditolak:
// UUID kanonis (yang dibuat aplikasi) atau token base64url
// minimal 32 karakter.
const SYNC_LINK_ID_RE =
  /^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_-]{32,128})$/;
function validSyncLinkId(v) {
  return typeof v === "string" && SYNC_LINK_ID_RE.test(v);
}
// Payload wajib string JSON objek (bukan array/skalar/kosong).
// Mengembalikan pesan error, atau null bila valid. Ukuran dicek
// terpisah sebagai 413 di handler.
function validateSyncPayload(payload, ownerAccountId = null, ownerEmailMasked = null) {
  if (typeof payload !== "string" || !payload.trim()) return "payload wajib";
  let parsed;
  try { parsed = JSON.parse(payload); } catch { return "payload bukan JSON"; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
    return "payload wajib objek JSON";
  if (!Array.isArray(parsed.accounts)) return "payload sesi tidak valid";
  if (parsed.externalAgents !== undefined && !Array.isArray(parsed.externalAgents))
    return "payload sesi tidak valid";
  if (parsed.accountCookies !== undefined &&
      (!parsed.accountCookies || typeof parsed.accountCookies !== "object" ||
       Array.isArray(parsed.accountCookies)))
    return "payload sesi tidak valid";
  if (parsed.profile !== undefined &&
      (!parsed.profile || typeof parsed.profile !== "object" ||
       Array.isArray(parsed.profile)))
    return "payload sesi tidak valid";
  if (parsed.profileReset !== undefined && typeof parsed.profileReset !== "boolean")
    return "payload sesi tidak valid";
  if ("groupChats" in parsed || "directChats" in parsed || "activityTasks" in parsed)
    return "payload sesi tidak valid";
  // Stamp owner buatan klien tidak dipercaya: bila hadir wajib
  // cocok persis sesi login; server menimpa stamp-nya sendiri.
  if (parsed.ownerAccountId !== undefined &&
      (typeof parsed.ownerAccountId !== "string" ||
       (ownerAccountId && parsed.ownerAccountId !== ownerAccountId)))
    return "payload bukan milik akun ini";
  if (parsed.ownerEmailMasked !== undefined &&
      (typeof parsed.ownerEmailMasked !== "string" ||
       (ownerEmailMasked && parsed.ownerEmailMasked !== ownerEmailMasked)))
    return "payload bukan milik akun ini";
  return null;
}
const meaningful = (v) => {
  if (v === null || v === undefined || v === "" || v === false) return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v).length > 0;
  return true;
};
const SYNC_KNOWN_KEYS = new Set(["schemaVersion", "exportedAtMs", "sourcePlatform",
  "accounts", "externalAgents", "accountCookies", "profile", "profileReset",
  "ownerAccountId", "ownerEmailMasked"]);
// "Kosong" menyeluruh: sesi Muse + agent eksternal + cookie +
// profil berharga + kunci tak dikenal berisi. Set kosong akun
// kedua (accounts/externalAgents [], profile {}, profileReset)
// adalah satu-satunya bentuk kosong yang sah.
function syncPayloadCounts(parsed) {
  const profile = parsed?.profile && typeof parsed.profile === "object" &&
    !Array.isArray(parsed.profile) ? parsed.profile : {};
  const hasProfile = Object.values(profile).some(meaningful);
  const cookies = parsed?.accountCookies && typeof parsed.accountCookies === "object"
    ? Object.keys(parsed.accountCookies).length : 0;
  const unknown = parsed && typeof parsed === "object"
    ? Object.entries(parsed).some(([k, v]) => !SYNC_KNOWN_KEYS.has(k) && meaningful(v))
    : false;
  const accounts = Array.isArray(parsed?.accounts) ? parsed.accounts.length : 0;
  const externalAgents = Array.isArray(parsed?.externalAgents)
    ? parsed.externalAgents.length : 0;
  return { accounts, externalAgents, hasProfile,
    empty: accounts === 0 && externalAgents === 0 && cookies === 0 &&
      !hasProfile && !unknown };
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
// AAD tulisan baru (metadata aad:3) = user_id + linkId +
// blob_version + metadata hitungan/kosong/profil + owner:
// ciphertext tidak bisa dipindah antar user/tautan, di-rollback,
// atau metadata hitungannya diubah untuk meloloskan PUT kosong.
// Blob aad:2 (user+link+versi) dan blob lama tanpa aad (user_id
// saja) tetap bisa dibaca, termigrasi ke aad:3 pada PUT berikut.
function syncAad(userId, linkId, blobVersion, metaExtra = "") {
  return metaExtra
    ? `nodvane-sync-v3\n${userId}\n${linkId}\n${blobVersion}\n${metaExtra}`
    : `nodvane-sync-v2\n${userId}\n${linkId}\n${blobVersion}`;
}
function syncMetaExtra(counts, ownerAccountId) {
  return `${counts.accounts},${counts.externalAgents},` +
    `${counts.hasProfile ? 1 : 0},${counts.empty ? 1 : 0},${ownerAccountId}`;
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
      (meta.aad === undefined || meta.aad === 2 ||
       (meta.aad === 3 && Number.isInteger(meta.accounts) && meta.accounts >= 0 &&
        Number.isInteger(meta.externalAgents) && meta.externalAgents >= 0 &&
        typeof meta.profile === "boolean" && typeof meta.empty === "boolean")))
    return { kind: "v2", linkId: meta.linkId, nonce: meta.nonce,
      aad: meta.aad === 3 ? 3 : meta.aad === 2 ? 2 : 1,
      counts: meta.aad === 3 ? { accounts: meta.accounts,
        externalAgents: meta.externalAgents, hasProfile: meta.profile,
        empty: meta.empty } : null };
  return { kind: "legacy" };
}

// Hash dummy format sah untuk menyamakan waktu PBKDF2 login
// email tak dikenal / akun tanpa password (anti enumerasi timing).
const DUMMY_PASSWORD_HASH =
  "pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

// Checkout hanya host Lynk resmi https tanpa kredensial/port
// aneh: konfigurasi server yang salah/terkompromi tidak boleh
// mengarahkan pengguna ke phishing.
function isAllowedCheckoutUrl(value) {
  try {
    const u = new URL(String(value ?? ""));
    return u.protocol === "https:" && !u.username && !u.password &&
      (!u.port || u.port === "443") &&
      (u.hostname === "lynk.id" || u.hostname === "www.lynk.id");
  } catch { return false; }
}

// Validasi klaim ID token Google (murni, sebelum verifikasi
// tanda tangan). header/payload null/array/salar ditolak rapi,
// bukan crash. nonce: bila salah satu pihak menyebut nonce,
// keduanya wajib ada dan cocok persis.
function validateGoogleClaims(header, payload, clientId, at = nowSec(), nonce = null) {
  const plain = (v) => v && typeof v === "object" && !Array.isArray(v);
  if (!plain(header) || !plain(payload)) return false;
  if (header.alg !== "RS256" || typeof header.kid !== "string" ||
      !header.kid || header.kid.length > 128) return false;
  if (header.typ !== undefined && header.typ !== "JWT") return false;
  if (payload.aud !== clientId) return false;
  if (!["accounts.google.com", "https://accounts.google.com"].includes(payload.iss))
    return false;
  if (!Number.isFinite(payload.exp) || payload.exp <= at) return false;
  if (!Number.isFinite(payload.iat) || payload.iat > at + 300 ||
      payload.iat < at - 3600) return false;
  if (payload.nbf !== undefined &&
      (!Number.isFinite(payload.nbf) || payload.nbf > at + 300)) return false;
  if (payload.email_verified !== true) return false;
  if (typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 255)
    return false;
  if (!normalizeEmail(payload.email)) return false;
  const tokenNonce = typeof payload.nonce === "string" && payload.nonce
    ? payload.nonce : null;
  const givenNonce = typeof nonce === "string" && nonce ? nonce : null;
  if ((tokenNonce || givenNonce) &&
      (!tokenNonce || !givenNonce || !timingSafeEqual(tokenNonce, givenNonce)))
    return false;
  return true;
}

// Worker backend Akun & Premium Nodvane.
// Terdeploy di Cloudflare (Worker + D1 nodvane-account); konfigurasi
// google/email/checkout per plan dinyatakan jujur via /auth/config
// dan endpoint yang belum terkonfigurasi menjawab 501, bukan
// berpura-pura jalan. API key Lynk tidak dipakai jalur ini
// (checkout link + UTM + webhook Merchant Key) dan tidak boleh
// masuk aplikasi/repo.
//
// 0.8.55 (audit keamanan 0.8.54): tidak ada jalur dev-token atau
// gerbang harga tes di kode; webhook hanya v2; expectedVersion
// wajib; klaim basis terikat transaksional ke PUT pertama;
// tombstone riwayat + generasi monotonik; pengosongan save berisi
// wajib intent terbitan server; verifikasi email menetapkan
// password pemilik mailbox; sesi idle + re-auth destruktif.

const SESSION_DAYS = 30;
const SESSION_IDLE_DAYS = 14;
const REAUTH_WINDOW_SEC = 30 * 60;
const BODY_MAX_BYTES = 64 * 1024;
// Payload sesi maks ~384 KiB; body JSON membungkusnya sebagai
// string ter-escape, jadi batas body lebih longgar dari payload.
const SYNC_BODY_MAX_BYTES = 1024 * 1024;
const WEBHOOK_BODY_MAX_BYTES = 256 * 1024;
const EMAIL_TOKEN_TTL_SEC = 3600;
// Token email baru tidak membatalkan/mengganti token yang baru
// saja terbit: request berulang tidak bisa membatalkan kode
// pemilik mailbox atau membombardir emailnya.
const EMAIL_TOKEN_REISSUE_COOLDOWN_SEC = 300;
const EMPTY_INTENT_TTL_SEC = 300;
// Semua respons API no-store: respons terautentikasi (/me, GET
// sync berisi sesi Muse, status Premium) tidak boleh singgah di
// cache perantara/browser; respons publik pun tidak ada yang
// perlu di-cache.
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status,
    headers: { "content-type": "application/json",
      "cache-control": "no-store", ...headers } });
const err = (status, code) => json({ error: code }, status);
const reauthErr = () =>
  json({ error: "perlu masuk ulang", code: "reauth_required" }, 401);
const NO_STORE = { "cache-control": "no-store" };
class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const validNewPassword = (v) => typeof v === "string" &&
  v.length >= PASSWORD_MIN_LENGTH && v.length <= PASSWORD_MAX_LENGTH;
const changesOf = (res) => res?.meta?.changes ?? 0;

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
  // Nilai dashboard di-trim; URL wajib host Lynk resmi https;
  // URL/block kedua plan sama persis = salah paste, tidak siap.
  const rawUrl = planId === "monthly" ? env.LYNK_CHECKOUT_URL_MONTHLY : env.LYNK_CHECKOUT_URL_PERMANENT;
  const rawBlock = planId === "monthly" ? env.LYNK_BLOCK_MONTHLY : env.LYNK_BLOCK_PERMANENT;
  const url = typeof rawUrl === "string" ? rawUrl.trim() : "";
  const block = typeof rawBlock === "string" ? rawBlock.trim() : "";
  let valid = Boolean(env.LYNK_MERCHANT_KEY && url && block) &&
    isAllowedCheckoutUrl(url);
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

// --- Skema aditif idempoten ---
// Tabel/kolom/indeks baru dibuat bila belum ada; aman dijalankan
// berulang dan tidak mengubah data lama. Urutan deploy tidak lagi
// kritis: kode baru di atas DB lama memigrasi dirinya, migrasi
// manual (migrations/) tetap disediakan untuk owner.
let schemaReadyPromise = null;
function ensureSchema(env) {
  let pending = schemaReadyPromise;
  if (!pending) {
    pending = (async () => {
      const ddl = [
        "CREATE TABLE IF NOT EXISTS sync_tombstones(user_id TEXT PRIMARY KEY,deleted_at INTEGER NOT NULL,link_id TEXT)",
        "CREATE TABLE IF NOT EXISTS sync_state(user_id TEXT PRIMARY KEY,generation INTEGER NOT NULL DEFAULT 0,deleted_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS sync_link_history(user_id TEXT NOT NULL,link_id TEXT NOT NULL,deleted_at INTEGER NOT NULL,PRIMARY KEY(user_id,link_id))",
        "CREATE TABLE IF NOT EXISTS sync_empty_intents(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,link_id TEXT NOT NULL,expected_version INTEGER NOT NULL,payload_hash TEXT NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS google_token_replays(token_hash TEXT PRIMARY KEY,expires_at INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_payment_events_order ON payment_events(order_id,received_at)",
        "CREATE INDEX IF NOT EXISTS idx_email_tokens_user ON email_tokens(user_id,purpose)",
        "CREATE INDEX IF NOT EXISTS idx_email_tokens_expires ON email_tokens(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)",
        "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status,created_at)",
        "CREATE INDEX IF NOT EXISTS idx_empty_intents_user ON sync_empty_intents(user_id,expires_at)",
      ];
      for (const sql of ddl) await env.DB.prepare(sql).run();
      // Indeks unik satu pending per user+plan: best-effort, DB
      // lama yang sudah punya pending ganda tidak boleh membuat
      // semua request 500; checkout tetap memakai ulang pending.
      try { await env.DB.prepare(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_one_pending " +
        "ON orders(user_id,plan) WHERE status='pending'").run(); } catch {}
      // ALTER ADD COLUMN tidak idempoten di SQLite: kolom yang
      // sudah ada melempar, itu satu-satunya kegagalan yang ditelan.
      for (const sql of [
        "ALTER TABLE sessions ADD COLUMN auth_at INTEGER",
        "ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER",
        "ALTER TABLE email_tokens ADD COLUMN created_at INTEGER",
        "ALTER TABLE entitlements ADD COLUMN version INTEGER NOT NULL DEFAULT 0",
      ]) { try { await env.DB.prepare(sql).run(); } catch {} }
      await env.DB.batch([
        env.DB.prepare(
          "INSERT OR IGNORE INTO sync_state(user_id,generation,deleted_at) " +
          "SELECT id,COALESCE((SELECT blob_version FROM sync_blobs WHERE user_id=users.id),0)," +
          "(SELECT deleted_at FROM sync_tombstones WHERE user_id=users.id) FROM users"),
        env.DB.prepare(
          "INSERT OR IGNORE INTO sync_link_history(user_id,link_id,deleted_at) " +
          "SELECT user_id,link_id,deleted_at FROM sync_tombstones WHERE link_id IS NOT NULL"),
      ]);
    })();
    schemaReadyPromise = pending;
    pending.catch(() => { schemaReadyPromise = null; });
  }
  return pending;
}

// Body dibaca streaming dengan cap: byte ke-(max+1) membatalkan
// bacaan, body raksasa tidak pernah tertampung penuh di memori.
async function readBodyCapped(req, maxBytes) {
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (Number.isFinite(declared) && declared > maxBytes)
    throw new HttpError(413, "body terlalu besar");
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new HttpError(413, "body terlalu besar");
      }
      chunks.push(value);
    }
  } finally { try { reader.releaseLock(); } catch {} }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(buf);
}
async function bodyJson(req, maxBytes = BODY_MAX_BYTES) {
  const text = await readBodyCapped(req, maxBytes);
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
function clientIp(req) {
  const ip = (req.headers.get("cf-connecting-ip") ?? "").trim();
  return /^[0-9a-fA-F:.]{3,64}$/.test(ip) ? ip : "unknown";
}
// Bucket rate-limit disimpan sebagai hash: email/IP tidak pernah
// plaintext di DB. Jendela tetap per jam kecuali disebut lain.
async function rateLimit(env, bucket, limit, windowSec = 3600) {
  const key = (await sha256Hex(bucket)).slice(0, 48);
  const w = Math.floor(nowSec() / windowSec) * windowSec;
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits(bucket,window_start,count) VALUES(?,?,1) " +
    "ON CONFLICT(bucket,window_start) DO UPDATE SET count=count+1 RETURNING count"
  ).bind(key, w).first();
  return row.count <= limit;
}
async function rateCount(env, bucket, windowSec = 3600) {
  const key = (await sha256Hex(bucket)).slice(0, 48);
  const w = Math.floor(nowSec() / windowSec) * windowSec;
  const row = await env.DB.prepare(
    "SELECT count FROM rate_limits WHERE bucket=? AND window_start=?"
  ).bind(key, w).first();
  return row?.count ?? 0;
}
// Berlapis spesifik -> global, berhenti di lapisan pertama yang
// habis: penyerang mengunci bucket-nya sendiri, bukan korban
// (per email+IP, bukan per email saja) dan bukan global.
async function rateLimits(env, specs) {
  for (const [bucket, limit, windowSec] of specs) {
    if (!(await rateLimit(env, bucket, limit, windowSec ?? 3600))) return false;
  }
  return true;
}
async function audit(env, userId, action, detail = "") {
  await env.DB.prepare("INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)")
    .bind(userId, action, String(detail).slice(0, 200), nowSec()).run();
}
async function createSession(env, userId) {
  const token = randomToken(32);
  const at = nowSec();
  await env.DB.prepare(
    "INSERT INTO sessions(token_hash,user_id,created_at,expires_at,auth_at,last_seen_at) VALUES(?,?,?,?,?,?)"
  ).bind(await sha256Hex(token), userId, at, at + SESSION_DAYS * 86400, at, at).run();
  return token;
}
async function requireUser(req, env) {
  const auth = req.headers.get("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return null;
  const at = nowSec();
  const row = await env.DB.prepare(
    "SELECT u.*,s.token_hash AS _token_hash,s.auth_at AS _auth_at," +
    "s.last_seen_at AS _last_seen,s.created_at AS _session_created " +
    "FROM sessions s JOIN users u ON u.id=s.user_id " +
    "WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? " +
    "AND COALESCE(s.last_seen_at,s.created_at)>? AND u.deleted_at IS NULL"
  ).bind(await sha256Hex(auth.slice(7)), at, at - SESSION_IDLE_DAYS * 86400).first();
  if (!row) return null;
  // Sentuh last_seen maks sekali per jam: idle timeout nyata
  // tanpa write amplification tiap request.
  if (!row._last_seen || row._last_seen < at - 3600) {
    await env.DB.prepare("UPDATE sessions SET last_seen_at=? WHERE token_hash=?")
      .bind(at, row._token_hash).run().catch(() => {});
    row._last_seen = at;
  }
  return row;
}
// Aksi destruktif wajib autentikasi segar: login dalam 30 menit
// terakhir, atau password akun ini dikirim ulang di body.
async function requireRecentAuth(env, user, password) {
  const at = nowSec();
  if (user._auth_at && at - user._auth_at <= REAUTH_WINDOW_SEC) return true;
  if (typeof password === "string" && password.length <= PASSWORD_MAX_LENGTH &&
      user.password_hash && await verifyPassword(password, user.password_hash)) {
    await env.DB.prepare("UPDATE sessions SET auth_at=?,last_seen_at=? WHERE token_hash=?")
      .bind(at, at, user._token_hash).run();
    user._auth_at = at;
    return true;
  }
  return false;
}
async function entitlement(env, userId) {
  return env.DB.prepare("SELECT * FROM entitlements WHERE user_id=?").bind(userId).first();
}
function mePayload(user, ent) {
  return { accountId: user.id, email: user.email, emailMasked: maskEmail(user.email), emailVerified: !!user.email_verified_at,
    ...premiumStatus(ent) };
}

// Email transaksional: Resend (domain terverifikasi) atau Brevo
// (single sender terverifikasi, tanpa domain sendiri). Token
// hanya pernah keluar lewat email pemilik mailbox; tidak ada
// jalur respons yang membocorkannya.
function parseMailFrom(value) {
  const m = /^\s*(.*?)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>\s*$/.exec(value ?? "");
  if (m) return { name: m[1] || "Nodvane", email: m[2] };
  const bare = String(value ?? "").trim();
  return /^[^<>\s]+@[^<>\s]+$/.test(bare) ? { name: "Nodvane", email: bare } : null;
}
async function sendEmailToken(env, email, purpose, token) {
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
  const at = nowSec();
  // Token segar yang masih hidup tidak diganti: request berulang
  // tidak membatalkan kode di mailbox pemilik dan tidak menghabiskan
  // kuota kirim alamat itu.
  const recent = await env.DB.prepare(
    "SELECT token_hash FROM email_tokens WHERE user_id=? AND purpose=? " +
    "AND used_at IS NULL AND expires_at>? AND COALESCE(created_at,0)>? LIMIT 1"
  ).bind(user.id, purpose, at, at - EMAIL_TOKEN_REISSUE_COOLDOWN_SEC).first();
  if (recent) return { throttled: true };
  // Gabungan register+reset: maks 5 email token per alamat per jam.
  if (!(await rateLimit(env, `email-send:${user.email}`, 5)))
    return { throttled: true };
  await env.DB.prepare(
    "UPDATE email_tokens SET used_at=? WHERE user_id=? AND purpose=? AND used_at IS NULL"
  ).bind(at, user.id, purpose).run();
  const token = randomToken(24);
  await env.DB.prepare(
    "INSERT INTO email_tokens(token_hash,user_id,purpose,expires_at,created_at) VALUES(?,?,?,?,?)"
  ).bind(await sha256Hex(token), user.id, purpose, at + EMAIL_TOKEN_TTL_SEC, at).run();
  return sendEmailToken(env, user.email, purpose, token);
}
function emailDelivery(env, sent) {
  if (sent?.throttled || (sent && !sent.failed)) return "queued";
  return authConfig(env).email ? "failed" : "not_configured";
}
// Konsumsi token atomik satu pernyataan: dua request bersamaan
// dengan token sama, hanya satu yang menang.
async function consumeEmailToken(env, token, purpose) {
  if (typeof token !== "string" || token.length < 16 || token.length > 128) return null;
  const at = nowSec();
  const row = await env.DB.prepare(
    "UPDATE email_tokens SET used_at=? WHERE token_hash=? AND purpose=? " +
    "AND used_at IS NULL AND expires_at>? RETURNING user_id"
  ).bind(at, await sha256Hex(token), purpose, at).first();
  return row?.user_id ?? null;
}

async function register(req, env) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || !validNewPassword(b?.password))
    return err(400, "email/password tidak valid");
  const ip = clientIp(req);
  if (!(await rateLimits(env, [
    [`register:${email}:${ip}`, 5], [`register-ip:${ip}`, 60],
    ["register-global", 5000]]))) return err(429, "terlalu sering");
  // Jangan membuat akun yang tidak akan pernah bisa diverifikasi.
  if (!authConfig(env).email) return err(501, "email belum dikonfigurasi");
  // Hash selalu dihitung (baru maupun sudah terdaftar) supaya
  // waktu respons tidak membedakan keberadaan akun. Password
  // register hanya sementara: verifikasi mailbox yang menetapkan
  // password sah (lihat verify-email), jadi pre-hijack mati.
  const passwordHash = await hashPassword(b.password);
  const findExisting = () => env.DB.prepare(
    "SELECT id,email,email_verified_at FROM users WHERE email=? AND deleted_at IS NULL")
    .bind(email).first();
  let existing = await findExisting();
  if (!existing) {
    const user = { id: randomId(), email };
    try {
      await env.DB.prepare(
        "INSERT INTO users(id,email,password_hash,created_at) VALUES(?,?,?,?)"
      ).bind(user.id, email, passwordHash, nowSec()).run();
      const sent = await issueEmailToken(env, user, "verify");
      await audit(env, user.id, "register");
      return json({ ok: true, emailDelivery: emailDelivery(env, sent) }, 202);
    } catch {
      // Race register bersamaan: yang kalah memperlakukan baris
      // pemenang seperti akun yang sudah ada, bukan 500.
      existing = await findExisting();
      if (!existing) throw new HttpError(500, "kesalahan server");
    }
  }
  if (!existing.email_verified_at) {
    // Password TIDAK ditimpa; hanya kode verifikasi ke mailbox.
    const sent = await issueEmailToken(env, existing, "verify");
    return json({ ok: true, emailDelivery: emailDelivery(env, sent) }, 202);
  }
  // Jawaban sama untuk email terverifikasi: jangan jadi oracle akun.
  return json({ ok: true, emailDelivery: "queued" }, 202);
}

async function login(req, env) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || typeof b?.password !== "string" || b.password.length > PASSWORD_MAX_LENGTH)
    return err(400, "tidak valid");
  const ip = clientIp(req);
  // Anti-lockout: batas ketat per email+IP dan per IP; bucket per
  // email saja longgar (100/jam) supaya penyerang tidak mengunci
  // korban dari IP lain.
  if (!(await rateLimits(env, [
    [`login:${email}:${ip}`, 10], [`login-ip:${ip}`, 100],
    [`login-email:${email}`, 100], ["login-global", 20000]])))
    return err(429, "terlalu sering");
  const user = await env.DB.prepare(
    "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
  // PBKDF2 selalu jalan, termasuk email tak dikenal / akun Google
  // saja: status + waktu tidak membedakan keberadaan akun.
  const ok = await verifyPassword(b.password, user?.password_hash ?? DUMMY_PASSWORD_HASH);
  if (!user?.password_hash || !ok) return err(401, "email atau password salah");
  if (!user.email_verified_at) return err(403, "email belum diverifikasi");
  const token = await createSession(env, user.id);
  await audit(env, user.id, "login_email");
  return json({ token, ...mePayload(user, await entitlement(env, user.id)) });
}

// Verifikasi ID token Google RS256 terhadap JWKS Google. aud wajib
// GOOGLE_CLIENT_ID owner; tanpa itu endpoint tertutup.
let jwksCache = { clientId: null, at: 0, keys: [] };
let jwksUnknownKidRefreshAt = 0;
async function googleLogin(req, env) {
  if (!env.GOOGLE_CLIENT_ID) return err(501, "google belum dikonfigurasi");
  const ip = clientIp(req);
  if (!(await rateLimits(env, [[`google-ip:${ip}`, 120], ["google-global", 20000]])))
    return err(429, "terlalu sering");
  const b = await bodyJson(req);
  if (typeof b?.idToken !== "string" || b.idToken.length > 8192)
    return err(400, "token tidak valid");
  const parts = b.idToken.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) return err(400, "token tidak valid");
  const dec = (s) => JSON.parse(new TextDecoder().decode(base64UrlDecode(s)));
  let header, payload;
  try { header = dec(parts[0]); payload = dec(parts[1]); } catch { return err(400, "token tidak valid"); }
  if (!validateGoogleClaims(header, payload, env.GOOGLE_CLIENT_ID, nowSec(), b?.nonce ?? null))
    return err(401, "token ditolak");
  // kid tak dikenal pada cache segar = kemungkinan rotasi kunci:
  // refresh JWKS sekali, lalu cooldown 5 menit untuk kid asing
  // berikutnya supaya kid acak tidak memicu fetch berulang.
  const fetchJwks = async () => {
    try {
      const r = await fetchWithTimeout(env, "https://www.googleapis.com/oauth2/v3/certs");
      if (!r.ok) return false;
      const data = await r.json();
      if (!Array.isArray(data?.keys)) return false;
      jwksCache = { clientId: env.GOOGLE_CLIENT_ID, at: Date.now(), keys: data.keys.slice(0, 32) };
      return true;
    } catch { return false; }
  };
  if (jwksCache.clientId !== env.GOOGLE_CLIENT_ID) {
    jwksCache = { clientId: env.GOOGLE_CLIENT_ID, at: 0, keys: [] };
    jwksUnknownKidRefreshAt = 0;
  }
  let refreshed = false;
  if (Date.now() - jwksCache.at > 3600e3) {
    if (!(await fetchJwks())) return err(502, "jwks google gagal");
    refreshed = true;
  }
  let jwk = jwksCache.keys.find((k) => k?.kid === header.kid);
  if (!jwk && !refreshed) {
    if (Date.now() - jwksUnknownKidRefreshAt < 300e3)
      return err(401, "kunci google tidak dikenal");
    jwksUnknownKidRefreshAt = Date.now();
    if (!(await fetchJwks())) return err(502, "jwks google gagal");
    jwk = jwksCache.keys.find((k) => k?.kid === header.kid);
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
  // ID token sekali pakai: token bocor yang sudah dipakai sah
  // tidak bisa di-replay sampai exp.
  try {
    await env.DB.prepare(
      "INSERT INTO google_token_replays(token_hash,expires_at) VALUES(?,?)"
    ).bind(await sha256Hex(b.idToken), payload.exp).run();
  } catch { return err(401, "token ditolak"); }
  const email = normalizeEmail(payload.email);
  const findIdent = () => env.DB.prepare(
    "SELECT user_id FROM identities WHERE provider='google' AND subject=?")
    .bind(payload.sub).first();
  let ident = await findIdent();
  let user;
  if (ident) {
    user = await env.DB.prepare("SELECT * FROM users WHERE id=? AND deleted_at IS NULL")
      .bind(ident.user_id).first();
    if (!user) return err(401, "akun tidak aktif");
  } else {
    user = await env.DB.prepare("SELECT * FROM users WHERE email=? AND deleted_at IS NULL")
      .bind(email).first();
    if (user && !user.email_verified_at) {
      // Google membuktikan kepemilikan mailbox: akun belum
      // terverifikasi (mungkin pre-hijack) diverifikasi, password
      // awal yang belum terbukti pemiliknya dihapus, lalu ditaut.
      await env.DB.prepare(
        "UPDATE users SET email_verified_at=?,password_hash=NULL WHERE id=?")
        .bind(nowSec(), user.id).run();
      user.email_verified_at = nowSec();
      user.password_hash = null;
    }
    if (!user) {
      user = { id: randomId(), email, email_verified_at: nowSec() };
      try {
        await env.DB.prepare(
          "INSERT INTO users(id,email,email_verified_at,created_at) VALUES(?,?,?,?)"
        ).bind(user.id, email, nowSec(), nowSec()).run();
      } catch {
        // Race buat akun email sama: pakai baris pemenang.
        user = await env.DB.prepare(
          "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
        if (!user) throw new HttpError(500, "kesalahan server");
        if (!user.email_verified_at) {
          await env.DB.prepare(
            "UPDATE users SET email_verified_at=?,password_hash=NULL WHERE id=?")
            .bind(nowSec(), user.id).run();
          user.email_verified_at = nowSec();
        }
      }
    }
    try {
      await env.DB.prepare(
        "INSERT INTO identities(provider,subject,user_id,created_at) VALUES('google',?,?,?)"
      ).bind(payload.sub, user.id, nowSec()).run();
    } catch {
      // Race taut identity: subjek sudah tertaut; login sebagai
      // pemilik tautan itu (identity adalah kunci, bukan email).
      ident = await findIdent();
      if (!ident) throw new HttpError(500, "kesalahan server");
      if (ident.user_id !== user.id) {
        user = await env.DB.prepare(
          "SELECT * FROM users WHERE id=? AND deleted_at IS NULL")
          .bind(ident.user_id).first();
        if (!user) return err(401, "akun tidak aktif");
      }
    }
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
  // memblokir plan yang sudah siap. planConfig sudah mewajibkan
  // host Lynk resmi.
  if (!planCheckoutReady(env, plan.id) || !base)
    return err(501, "pembayaran belum dikonfigurasi");
  const checkoutUrl = (orderId) => {
    const url = new URL(base);
    url.searchParams.set("utm_source", "nodvane");
    url.searchParams.set("utm_content", orderId);
    return url.toString();
  };
  const currentEnt = await entitlement(env, user.id);
  // Permanen aktif: checkout plan apa pun dobel bayar, blokir.
  if (currentEnt?.plan === "permanent" && !currentEnt.revoked_at)
    return err(409, "Premium permanen sudah aktif");
  // Order pending segar plan ini dipakai ulang, bukan order kedua
  // yang bisa ikut terbayar (dobel bayar). Pending kedaluwarsa /
  // harga snapshot beda ditutup, order baru dibuat.
  const pending = await env.DB.prepare(
    "SELECT * FROM orders WHERE user_id=? AND plan=? AND status='pending' " +
    "ORDER BY created_at DESC LIMIT 1").bind(user.id, plan.id).first();
  if (pending && nowSec() - pending.created_at <= ORDER_PENDING_TTL_SEC &&
      pending.price_idr === plan.priceIdr) {
    return json({ orderId: pending.id, plan: plan.id, priceIdr: pending.price_idr,
      checkoutUrl: checkoutUrl(pending.id), reused: true });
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
    return json({ orderId: winner.id, plan: plan.id, priceIdr: winner.price_idr,
      checkoutUrl: checkoutUrl(winner.id), reused: true });
  }
  await audit(env, user.id, "checkout_create", plan.id);
  return json({ orderId, plan: plan.id, priceIdr: plan.priceIdr,
    checkoutUrl: checkoutUrl(orderId) });
}

// Body webhook dibaca longgar: JSON, form-urlencoded, atau kosong,
// tetap dengan cap streaming. Ping Test URL Lynk tidak membawa
// signature; ping dikenali dari event test ATAU ketiadaan total
// field pembayaran + signature, dan tidak mengubah apa pun.
// Event pembayaran wajib signature v2 (HMAC raw body); v1 mati.
async function webhookBody(req) {
  const text = await readBodyCapped(req, WEBHOOK_BODY_MAX_BYTES);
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
// token, dan signature tidak pernah dicatat. Audit D1 disampling
// 30/jam supaya endpoint publik tidak mengisi DB; ping tidak
// dicatat. Kegagalan pencatatan tidak menggagalkan webhook.
async function logWebhookDiag(env, diag) {
  if (diag.outcome === "test") return;
  try { console.log(JSON.stringify({ tag: "lynk_webhook_diag", ...diag })); } catch {}
  try {
    if (await rateLimit(env, "lynk-diag", 30))
      await env.DB.prepare(
        "INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(NULL,?,?,?)"
      ).bind("lynk_webhook_diag", JSON.stringify(diag).slice(0, 1800), nowSec()).run();
  } catch {}
}

async function lynkWebhook(req, env) {
  const ip = clientIp(req);
  if (!(await rateLimits(env, [[`webhook-ip:${ip}`, 3000], ["webhook-global", 50000]])))
    return err(429, "terlalu sering");
  const { body, meta, raw } = await webhookBody(req);
  const p = parseLynkWebhook(body);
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
  if (LYNK_TEST_EVENTS.has(p.event) || (!isPayment && !hasPaymentFields && !givenV2))
    return reply("test", json({ ok: true, test: true }));
  if (!env.LYNK_MERCHANT_KEY)
    return reply("not_configured", err(501, "webhook belum dikonfigurasi"));
  const idOk = (v) => (typeof v === "string" || typeof v === "number") &&
    String(v).length >= 1 && String(v).length <= 128;
  if (!idOk(p.messageId) || !idOk(p.refId) || p.grandTotal == null)
    return reply("missing_fields", err(400, "field webhook kurang"));
  // Hanya v2: HMAC timestamp+newline+raw body, toleransi 5 menit.
  // Delivery tanpa header v2 (termasuk signature v1 lama) ditolak.
  if (!givenV2 || !timestamp ||
      !(await verifyLynkSignatureV2(timestamp, raw, givenV2, env.LYNK_MERCHANT_KEY)))
    return reply("bad_signature_v2", err(401, "tanda tangan tidak valid"));
  diag.signatureVersion = "v2";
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
  const order = typeof p.orderToken === "string" && p.orderToken.length <= 128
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
  // Jumlah wajib customerPay rupiah utuh persis >= harga snapshot
  // (payload nyata: customerPay = yang dibayar pelanggan,
  // grandTotal bisa terpotong fee). Tanpa customerPay ditolak;
  // tidak ada gerbang nominal tes di kode. Block wajib cocok
  // konfigurasi plan pada field block resmi item bertoken.
  const amount = Number(p.customerPay);
  if (!Number.isInteger(amount) || amount < order.price_idr) {
    await record("rejected");
    return reply("rejected_amount", err(422, "jumlah tidak cocok"));
  }
  const expectedBlock = planConfig(env, order.plan).block;
  const blockCandidates = Array.isArray(p.blockIds) ? p.blockIds : [];
  if (!expectedBlock || !blockCandidates.includes(expectedBlock)) {
    await record("rejected");
    return reply("rejected_block", err(422, "produk tidak cocok"));
  }
  const paidAt = nowSec();
  const duplicateEntitlement = (await entitlement(env, order.user_id))?.plan === "permanent";
  const results = await env.DB.batch([
    env.DB.prepare("UPDATE orders SET status='paid',lynk_ref_id=?,paid_at=? WHERE id=? AND status='pending'")
      .bind(String(p.refId), paidAt, order.id),
    // Entitlement hanya bila transisi order benar-benar terjadi
    // (race expired-vs-received tidak bocor), stacking di SQL agar
    // dua monthly bersamaan tidak saling menimpa. version naik
    // untuk CAS refund.
    env.DB.prepare(
      "INSERT INTO entitlements(user_id,plan,premium_until,revoked_at,revoke_reason,updated_at,version) " +
      "SELECT ?,?,?,NULL,NULL,?,1 WHERE EXISTS(SELECT 1 FROM orders WHERE id=? AND status='paid' AND lynk_ref_id=?) " +
      "ON CONFLICT(user_id) DO UPDATE SET " +
      "plan=CASE WHEN entitlements.plan='permanent' AND entitlements.revoked_at IS NULL THEN 'permanent' ELSE excluded.plan END," +
      "premium_until=CASE WHEN entitlements.plan='permanent' AND entitlements.revoked_at IS NULL THEN NULL " +
      "WHEN excluded.plan='permanent' THEN NULL " +
      "WHEN entitlements.plan='monthly' AND entitlements.revoked_at IS NULL AND entitlements.premium_until>? " +
      "THEN entitlements.premium_until+2592000 ELSE excluded.premium_until END," +
      "revoked_at=NULL,revoke_reason=NULL,updated_at=excluded.updated_at," +
      "version=entitlements.version+1"
    ).bind(order.user_id, order.plan,
      order.plan === "permanent" ? null : paidAt + 2592000, paidAt,
      order.id, String(p.refId), paidAt),
    env.DB.prepare(
      "INSERT INTO payment_events(message_id,order_id,event,result,received_at) VALUES(?,?,?,?,?) " +
      "ON CONFLICT(message_id) DO UPDATE SET order_id=excluded.order_id,event=excluded.event," +
      "result=excluded.result,received_at=excluded.received_at"
    ).bind(String(p.messageId), order.id, p.event, "applied", nowSec()),
  ]);
  if (changesOf(results?.[0]) !== 1) {
    await record("rejected");
    return reply("rejected_race", err(422, "order tidak lagi pending"));
  }
  await audit(env, order.user_id,
    duplicateEntitlement && order.plan !== "permanent" ? "premium_duplicate_payment" : "premium_activated",
    order.plan);
  return reply("applied", json({ ok: true,
    ...(duplicateEntitlement && order.plan !== "permanent" ? { duplicateEntitlement: true } : {}) }));
}

// Sync sesi otomatis v2: multi-akun, tanpa tombol, tanpa
// passphrase. Per akun Nodvane satu sesi Muse tertaut (linkId).
// Server mengenkripsi payload AES-256-GCM (secret
// SYNC_ENCRYPTION_KEY, AAD user+link+versi+metadata+owner) dan
// hanya menyimpan ciphertext + metadata. BUKAN end-to-end:
// operator pemegang secret + DB teknis bisa membuka isi sesi
// (THREAT-MODEL.md). Secret hilang/invalid: 503, plaintext tidak
// pernah disimpan sebagai gantinya.
//
// Generasi monotonik per user (sync_state.generation) tidak pernah
// reset, termasuk sesudah DELETE: expectedVersion WAJIB sama
// dengan generasi kini (0 hanya untuk user yang belum pernah
// sync). Setiap linkId yang pernah dihapus masuk riwayat
// (sync_link_history) dan tidak bisa hidup lagi lewat replay,
// berapa pun link lain yang datang sesudahnya.
//
// Klaim basis lokal: PUT pertama boleh membawa claimOwnerEmail
// (email penuh pemilik basis lama, bukan tersamar). Pemeriksaan
// "save pemilik lama masih ada" adalah syarat atomik di dalam
// INSERT yang sama, bukan cek boolean terpisah: save pemilik yang
// dibuat di tengah tetap menang dan PUT klaim ditolak 409
// "basis milik akun lain". Tidak ada endpoint owner-check oracle.
async function ensureSyncState(env, userId) {
  await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO sync_state(user_id,generation,deleted_at) VALUES(?," +
      "COALESCE((SELECT blob_version FROM sync_blobs WHERE user_id=?),0)," +
      "(SELECT deleted_at FROM sync_tombstones WHERE user_id=?))")
      .bind(userId, userId, userId),
    env.DB.prepare(
      "INSERT OR IGNORE INTO sync_link_history(user_id,link_id,deleted_at) " +
      "SELECT user_id,link_id,deleted_at FROM sync_tombstones " +
      "WHERE user_id=? AND link_id IS NOT NULL").bind(userId),
    // Rekonsiliasi bila blob ditulis kode lama sesudah backfill.
    env.DB.prepare(
      "UPDATE sync_state SET generation=MAX(generation," +
      "COALESCE((SELECT blob_version FROM sync_blobs WHERE user_id=?),0)) " +
      "WHERE user_id=?").bind(userId, userId),
  ]);
  return env.DB.prepare("SELECT generation,deleted_at FROM sync_state WHERE user_id=?")
    .bind(userId).first();
}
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
async function decryptBlob(env, user, blob, cls) {
  const key = parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY);
  if (!key) return null;
  const aad = cls.aad === 3
    ? syncAad(user.id, cls.linkId, blob.blob_version,
        syncMetaExtra(cls.counts, user.id))
    : cls.aad === 2 ? syncAad(user.id, cls.linkId, blob.blob_version) : null;
  return decryptSyncPayload(key, user.id, blob.ciphertext, cls.nonce, aad);
}

async function syncPut(req, env, user) {
  // Rate limit SEBELUM parse body besar: banjir PUT tidak memaksa
  // server membaca/mengurai payload ~1 MiB berulang kali.
  if (!(await rateLimits(env, [
    [`sync-put:${user.id}`, 60], [`sync-put-ip:${clientIp(req)}`, 1200]])))
    return err(429, "terlalu sering");
  const b = await bodyJson(req, SYNC_BODY_MAX_BYTES);
  if (!validSyncLinkId(b?.linkId)) return err(400, "linkId tidak valid");
  const payloadErr = validateSyncPayload(b?.payload, user.id, maskEmail(user.email));
  if (payloadErr) return err(400, payloadErr);
  const payloadBytes = new TextEncoder().encode(b.payload).length;
  if (payloadBytes > SYNC_PAYLOAD_MAX_BYTES) return err(413, "payload terlalu besar");
  const expected = parseExpectedVersion(req, b);
  if (expected.error || expected.value === null)
    return err(400, "expectedVersion wajib");
  // Klaim pemilik basis: email penuh saja. Tersamar (mask) bukan
  // identitas dan ditolak; klaim atas email sendiri tidak berarti.
  let claimOwner = null;
  if (b?.claimOwnerEmail !== undefined && b.claimOwnerEmail !== null) {
    claimOwner = normalizeEmail(b.claimOwnerEmail);
    if (!claimOwner || String(b.claimOwnerEmail).includes("*"))
      return err(400, "claimOwnerEmail tidak valid");
    if (claimOwner === user.email) claimOwner = null;
  }
  const intentToken = typeof b?.emptyIntentToken === "string" &&
    b.emptyIntentToken.length >= 16 && b.emptyIntentToken.length <= 128
    ? b.emptyIntentToken : null;
  const key = parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY);
  if (!key) return err(503, "sync belum tersedia");
  // Server menstempel owner dari sesi; stamp klien yang cocok
  // ditimpa nilai server yang sama, yang tidak cocok sudah
  // ditolak validateSyncPayload di atas.
  const parsed = JSON.parse(b.payload);
  const counts = syncPayloadCounts(parsed);
  parsed.ownerAccountId = user.id;
  parsed.ownerEmailMasked = maskEmail(user.email);
  const stampedPayload = JSON.stringify(parsed);
  const state = await ensureSyncState(env, user.id);
  const generation = state?.generation ?? 0;
  const existing = await env.DB.prepare(
    "SELECT ciphertext,metadata,blob_version FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  const nextVersion = generation + 1;
  const { ciphertext, nonce } = await encryptSyncPayload(
    key, user.id, stampedPayload,
    syncAad(user.id, b.linkId, nextVersion, syncMetaExtra(counts, user.id)));
  const metadata = JSON.stringify({ v: 2, cipher: "aes-256-gcm",
    linkId: b.linkId, nonce, aad: 3, accounts: counts.accounts,
    externalAgents: counts.externalAgents, profile: counts.hasProfile,
    empty: counts.empty });
  const at = nowSec();
  const bumpState = env.DB.prepare(
    "UPDATE sync_state SET generation=generation+1 WHERE user_id=? AND generation=? " +
    "AND EXISTS(SELECT 1 FROM sync_blobs WHERE user_id=? AND blob_version=?)")
    .bind(user.id, generation, user.id, nextVersion);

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
    if (expected.value !== existing.blob_version || expected.value !== generation) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      return json({ error: "versi sesi berubah", blobVersion: generation }, 409);
    }
    // Guard dekripsi: save lama wajib terbaca dan kekosongannya
    // dinilai dari isi terdekripsi, bukan metadata yang bisa
    // diubah tulis DB terbatas. Tidak terbaca = taut ulang.
    let existingCounts;
    try {
      existingCounts = syncPayloadCounts(
        JSON.parse(await decryptBlob(env, user, existing, cls)));
    } catch {
      await audit(env, user.id, "sync_put_conflict", "tidak-terbaca");
      return err(410, "sesi tersimpan tidak terbaca, taut ulang");
    }
    // Save kosong tidak menimpa save berisi atas kata klien saja
    // (explicitEmpty diabaikan): wajib intent terbitan server
    // yang terikat user+link+versi+hash payload dan sekali pakai.
    const needsIntent = counts.empty && !existingCounts.empty;
    let intentHash = null;
    if (needsIntent) {
      if (!intentToken) {
        await audit(env, user.id, "sync_put_conflict", "kosong-menimpa-berisi");
        return err(409, "sesi kosong tidak menimpa sesi berisi");
      }
      intentHash = await sha256Hex(intentToken);
      const intent = await env.DB.prepare(
        "SELECT token_hash FROM sync_empty_intents WHERE token_hash=? AND user_id=? " +
        "AND link_id=? AND expected_version=? AND payload_hash=? " +
        "AND used_at IS NULL AND expires_at>?")
        .bind(intentHash, user.id, b.linkId, expected.value,
          await sha256Hex(b.payload), at).first();
      if (!intent) {
        await audit(env, user.id, "sync_put_conflict", "intent-kosong-tidak-sah");
        return err(409, "sesi kosong tidak menimpa sesi berisi");
      }
    }
    const stmts = [];
    if (needsIntent) stmts.push(env.DB.prepare(
      "UPDATE sync_empty_intents SET used_at=? WHERE token_hash=? AND used_at IS NULL")
      .bind(at, intentHash));
    stmts.push(env.DB.prepare(
      "UPDATE sync_blobs SET ciphertext=?,metadata=?,blob_version=?,updated_at=? " +
      "WHERE user_id=? AND blob_version=? " +
      "AND json_extract(metadata,'$.v')=2 AND json_extract(metadata,'$.linkId')=?" +
      (needsIntent
        ? " AND EXISTS(SELECT 1 FROM sync_empty_intents WHERE token_hash=? AND used_at IS NOT NULL)"
        : ""))
      .bind(...(needsIntent
        ? [ciphertext, metadata, nextVersion, at, user.id, expected.value, b.linkId, intentHash]
        : [ciphertext, metadata, nextVersion, at, user.id, expected.value, b.linkId])));
    stmts.push(bumpState);
    const results = await env.DB.batch(stmts);
    if (changesOf(results?.[needsIntent ? 1 : 0]) !== 1) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      const now = await ensureSyncState(env, user.id);
      return json({ error: "versi sesi berubah",
        blobVersion: now?.generation ?? generation }, 409);
    }
  } else {
    if (expected.value !== generation) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      return json({ error: "versi sesi berubah", blobVersion: generation }, 409);
    }
    const history = await env.DB.prepare(
      "SELECT link_id FROM sync_link_history WHERE user_id=? AND link_id=?")
      .bind(user.id, b.linkId).first();
    if (history) {
      await audit(env, user.id, "sync_put_conflict", "tombstone-link-lama");
      return err(409, "sesi sudah dihapus, taut ulang");
    }
    if (claimOwner) {
      const ownerSave = await env.DB.prepare(
        "SELECT u.id FROM users u JOIN sync_blobs sb ON sb.user_id=u.id " +
        "WHERE u.email=? AND u.id<>? AND u.deleted_at IS NULL LIMIT 1")
        .bind(claimOwner, user.id).first();
      if (ownerSave) {
        await audit(env, user.id, "sync_put_conflict", "klaim-pemilik-lain");
        return err(409, "basis milik akun lain");
      }
    }
    // INSERT kondisional satu pernyataan: generasi, riwayat
    // tombstone, ketiadaan blob, dan klaim pemilik dinilai atomik
    // bersama tulisan — race PUT/DELETE/save pemilik tidak bisa
    // menyelip di antara cek dan tulis.
    const results = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) " +
        "SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM sync_state WHERE user_id=? AND generation=?) " +
        "AND NOT EXISTS(SELECT 1 FROM sync_blobs WHERE user_id=?) " +
        "AND NOT EXISTS(SELECT 1 FROM sync_link_history WHERE user_id=? AND link_id=?) " +
        "AND (? IS NULL OR NOT EXISTS(SELECT 1 FROM users u JOIN sync_blobs sb ON sb.user_id=u.id " +
        "WHERE u.email=? AND u.id<>? AND u.deleted_at IS NULL))")
        .bind(user.id, ciphertext, metadata, nextVersion, at,
          user.id, generation, user.id, user.id, b.linkId,
          claimOwner, claimOwner, user.id),
      bumpState,
    ]);
    if (changesOf(results?.[0]) !== 1) {
      // Kalah race: nilai ulang sebabnya dari keadaan segar.
      const nowState = await ensureSyncState(env, user.id);
      const nowBlob = await env.DB.prepare(
        "SELECT metadata FROM sync_blobs WHERE user_id=?").bind(user.id).first();
      if (!nowBlob && claimOwner) {
        const ownerSave = await env.DB.prepare(
          "SELECT u.id FROM users u JOIN sync_blobs sb ON sb.user_id=u.id " +
          "WHERE u.email=? AND u.id<>? AND u.deleted_at IS NULL LIMIT 1")
          .bind(claimOwner, user.id).first();
        if (ownerSave) {
          await audit(env, user.id, "sync_put_conflict", "klaim-pemilik-lain");
          return err(409, "basis milik akun lain");
        }
      }
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      return json({ error: "versi sesi berubah",
        blobVersion: nowState?.generation ?? generation }, 409);
    }
  }
  await audit(env, user.id, "sync_put",
    `v${nextVersion} ${payloadBytes}B` +
    (counts.empty ? " kosong" : "") + (claimOwner ? " klaim" : ""));
  return json({ ok: true, blobVersion: nextVersion, updatedAt: at,
    versionGuard: true });
}

// Intent pengosongan terbitan server: hanya untuk menimpa save
// berisi yang ada dengan set kosong, terikat link+versi+hash
// payload persis, 5 menit, sekali pakai, wajib auth segar.
async function syncEmptyIntent(req, env, user) {
  if (!(await rateLimit(env, `sync-empty-intent:${user.id}`, 10)))
    return err(429, "terlalu sering");
  const b = await bodyJson(req);
  if (!validSyncLinkId(b?.linkId) ||
      !Number.isInteger(b?.expectedVersion) || b.expectedVersion < 0 ||
      typeof b?.payloadHash !== "string" || !/^[0-9a-f]{64}$/.test(b.payloadHash))
    return err(400, "intent tidak valid");
  if (!(await requireRecentAuth(env, user, b?.password))) return reauthErr();
  const blob = await env.DB.prepare(
    "SELECT ciphertext,metadata,blob_version FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  if (!blob) return err(404, "belum ada sesi tersimpan");
  const cls = classifySyncMetadata(blob.metadata);
  if (cls.kind === "legacy") return err(409, "sesi lama, taut ulang");
  if (cls.linkId !== b.linkId || blob.blob_version !== b.expectedVersion)
    return json({ error: "versi sesi berubah", blobVersion: blob.blob_version }, 409);
  let counts;
  try {
    counts = syncPayloadCounts(JSON.parse(await decryptBlob(env, user, blob, cls)));
  } catch { return err(410, "sesi tersimpan tidak terbaca, taut ulang"); }
  if (counts.empty) return err(409, "sesi sudah kosong");
  const token = randomToken(32);
  const expiresAt = nowSec() + EMPTY_INTENT_TTL_SEC;
  await env.DB.prepare(
    "INSERT INTO sync_empty_intents(token_hash,user_id,link_id,expected_version,payload_hash,expires_at) " +
    "VALUES(?,?,?,?,?,?)")
    .bind(await sha256Hex(token), user.id, b.linkId, b.expectedVersion,
      b.payloadHash, expiresAt).run();
  await audit(env, user.id, "sync_empty_intent", `v${b.expectedVersion}`);
  return json({ intentToken: token, expiresAt });
}

async function syncGet(env, user) {
  if (!(await rateLimit(env, `sync-get:${user.id}`, 60))) return err(429, "terlalu sering");
  const blob = await env.DB.prepare("SELECT * FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  if (!blob) {
    const state = await ensureSyncState(env, user.id);
    return json({ error: "belum ada sesi tersimpan", exists: false,
      deletedAt: state?.deleted_at ?? null,
      blobVersion: state?.generation ?? 0 }, 404);
  }
  const cls = classifySyncMetadata(blob.metadata);
  if (cls.kind === "legacy")
    return err(410, "sesi lama tidak terbaca, taut ulang");
  if (!parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY))
    return err(503, "sync belum tersedia");
  let payload;
  try {
    payload = await decryptBlob(env, user, blob, cls);
  } catch {
    // Secret berganti/rusak atau ciphertext/metadata diubah: sesi
    // tersimpan tidak terbaca, user taut ulang. Bukan 500.
    return err(410, "sesi tersimpan tidak terbaca, taut ulang");
  }
  return json({ exists: true, payload, linkId: cls.linkId,
    blobVersion: blob.blob_version, updatedAt: blob.updated_at });
}

async function syncDelete(req, env, user) {
  if (!(await rateLimit(env, `sync-delete:${user.id}`, 10)))
    return err(429, "terlalu sering");
  const b = await bodyJson(req).catch(() => null);
  if (!(await requireRecentAuth(env, user, b?.password))) return reauthErr();
  await ensureSyncState(env, user.id);
  const at = nowSec();
  // Satu transaksi: link masuk riwayat tombstone, blob hilang,
  // generasi naik (tidak reset). Replay PUT link lama sesudah ini
  // ditolak riwayat + generasi, kapan pun.
  await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO sync_link_history(user_id,link_id,deleted_at) " +
      "SELECT user_id,json_extract(metadata,'$.linkId'),? FROM sync_blobs " +
      "WHERE user_id=? AND json_extract(metadata,'$.v')=2 " +
      "AND json_extract(metadata,'$.linkId') IS NOT NULL").bind(at, user.id),
    env.DB.prepare("DELETE FROM sync_blobs WHERE user_id=?").bind(user.id),
    env.DB.prepare(
      "UPDATE sync_state SET generation=generation+1,deleted_at=? WHERE user_id=?")
      .bind(at, user.id),
    env.DB.prepare("DELETE FROM sync_empty_intents WHERE user_id=?").bind(user.id),
  ]);
  const state = await env.DB.prepare(
    "SELECT generation FROM sync_state WHERE user_id=?").bind(user.id).first();
  await audit(env, user.id, "sync_deleted");
  return json({ ok: true, deletedAt: at, blobVersion: state?.generation ?? 0,
    backupNote: "DB hidup terhapus; cadangan D1 kedaluwarsa maks 7 hari (free)" });
}

// Refund/chargeback manual owner (Lynk resmi hanya
// payment.received/expired). Entitlement dihitung ulang dari
// order paid tersisa dengan CAS version: dua refund bersamaan
// tidak bisa menulis entitlement basi yang menghidupkan Premium.
async function adminRevoke(req, env) {
  // 20 token salah/jam per IP mengunci endpoint untuk IP itu;
  // panggilan admin sah maks 60/jam global.
  const ip = clientIp(req);
  if ((await rateCount(env, `admin-fail:${ip}`)) >= 20)
    return err(429, "terlalu sering");
  const givenHash = await sha256Hex(req.headers.get("x-admin-token") ?? "");
  const expectedHash = env.ADMIN_TOKEN ? await sha256Hex(env.ADMIN_TOKEN) : null;
  if (!expectedHash || !timingSafeEqual(givenHash, expectedHash)) {
    await rateLimit(env, `admin-fail:${ip}`, Number.MAX_SAFE_INTEGER);
    return err(401, "ditolak");
  }
  if (!(await rateLimit(env, "admin-revoke", 60))) return err(429, "terlalu sering");
  const b = await bodyJson(req);
  if (typeof b?.orderId !== "string" || !b.orderId || b.orderId.length > 128)
    return err(400, "orderId wajib");
  const order = await env.DB.prepare("SELECT * FROM orders WHERE id=?").bind(b.orderId).first();
  if (!order) return err(404, "order tidak dikenal");
  // Uang masuk tanpa fulfilment (expired dibayar telat) yang sudah
  // di-refund manual di Lynk: tandai refunded, entitlement utuh.
  if (order.status === "expired" ||
      (order.status === "pending" && nowSec() - order.created_at > ORDER_PENDING_TTL_SEC)) {
    await env.DB.prepare(
      "UPDATE orders SET status='refunded' WHERE id=? AND status IN ('expired','pending')")
      .bind(order.id).run();
    await audit(env, order.user_id, "premium_refunded_no_entitlement", order.id);
    return json({ ok: true, alreadyRefunded: false, noEntitlement: true });
  }
  if (order.status !== "paid" && order.status !== "refunded")
    return err(409, "order belum paid");
  let transitioned = false;
  if (order.status === "paid") {
    const res = await env.DB.prepare(
      "UPDATE orders SET status='refunded' WHERE id=? AND status='paid'")
      .bind(order.id).run();
    transitioned = changesOf(res) === 1;
  }
  const reason = String(b?.reason ?? "refund").slice(0, 100);
  let next = null;
  for (let attempt = 0; attempt < 5; attempt++) {
    const paidOrders = await env.DB.prepare(
      "SELECT plan,paid_at,created_at FROM orders WHERE user_id=? AND status='paid' " +
      "ORDER BY COALESCE(paid_at,created_at) ASC").bind(order.user_id).all();
    next = recomputeEntitlement(paidOrders.results ?? paidOrders);
    const current = await entitlement(env, order.user_id);
    const at = nowSec();
    let res;
    if (!current) {
      try {
        res = await env.DB.prepare(
          "INSERT INTO entitlements(user_id,plan,premium_until,revoked_at,revoke_reason,updated_at,version) " +
          "VALUES(?,?,?,?,?,?,1)")
          .bind(order.user_id, next?.plan ?? order.plan, next?.premium_until ?? null,
            next ? null : at, next ? null : reason, at).run();
      } catch { continue; } // race insert: ulangi sebagai CAS update
    } else {
      res = await env.DB.prepare(
        "UPDATE entitlements SET plan=?,premium_until=?,revoked_at=?,revoke_reason=?," +
        "updated_at=?,version=version+1 WHERE user_id=? AND version=?")
        .bind(next?.plan ?? order.plan, next?.premium_until ?? null,
          next ? null : at, next ? null : reason, at,
          order.user_id, current.version ?? 0).run();
    }
    if (changesOf(res) === 1) break;
    if (attempt === 4) throw new HttpError(409, "refund bersamaan, coba lagi");
  }
  if (transitioned) await audit(env, order.user_id, "premium_revoked", order.id);
  return json({ ok: true, alreadyRefunded: !transitioned,
    ...premiumStatus(next ? { ...next, revoked_at: null } : { revoked_at: nowSec() }) });
}

// Retensi: data operasional kedaluwarsa dibersihkan berkala
// (cron harian + oportunistik maks sekali sehari global).
// Riwayat tombstone dan order keuangan tidak dihapus.
async function retentionCleanup(env) {
  if (!(await rateLimit(env, "retention-cleanup", 1, 86400))) return false;
  const at = nowSec();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM rate_limits WHERE window_start<?").bind(at - 2 * 86400),
    env.DB.prepare(
      "DELETE FROM email_tokens WHERE expires_at<? OR (used_at IS NOT NULL AND used_at<?)")
      .bind(at - 7 * 86400, at - 7 * 86400),
    env.DB.prepare(
      "DELETE FROM sessions WHERE expires_at<? OR (revoked_at IS NOT NULL AND revoked_at<?)")
      .bind(at - 30 * 86400, at - 30 * 86400),
    env.DB.prepare(
      "DELETE FROM audit_log WHERE action='lynk_webhook_diag' AND created_at<?")
      .bind(at - 30 * 86400),
    env.DB.prepare("DELETE FROM audit_log WHERE created_at<?").bind(at - 730 * 86400),
    env.DB.prepare("DELETE FROM payment_events WHERE received_at<?").bind(at - 400 * 86400),
    env.DB.prepare("DELETE FROM google_token_replays WHERE expires_at<?").bind(at),
    env.DB.prepare(
      "DELETE FROM sync_empty_intents WHERE expires_at<? OR (used_at IS NOT NULL AND used_at<?)")
      .bind(at - 86400, at - 86400),
  ]);
  return true;
}
let lastCleanupCheckAt = 0;
function maybeCleanup(env, ctx) {
  if (!ctx?.waitUntil) return;
  if (Date.now() - lastCleanupCheckAt < 3600e3) return;
  lastCleanupCheckAt = Date.now();
  ctx.waitUntil(ensureSchema(env).then(() => retentionCleanup(env)).catch(() => {}));
}

async function handle(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "OPTIONS") return corsPreflight(req);
      await ensureSchema(env);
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
        // Pre-hijack mati di sini: password sah ditetapkan pemilik
        // mailbox saat verifikasi. Tanpa password baru, password
        // awal register (belum terbukti pemiliknya) dihapus dan
        // pengguna menetapkan lewat reset.
        const hasPassword = b?.password !== undefined && b.password !== null;
        if (hasPassword && !validNewPassword(b.password))
          return err(400, "password tidak valid");
        const passwordHash = hasPassword ? await hashPassword(b.password) : null;
        const userId = await consumeEmailToken(env, b?.token, "verify");
        if (!userId) return err(400, "token tidak valid");
        await env.DB.batch([
          env.DB.prepare(
            "UPDATE users SET email_verified_at=?,password_hash=? WHERE id=?")
            .bind(nowSec(), passwordHash, userId),
          env.DB.prepare(
            "UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL")
            .bind(nowSec(), userId),
        ]);
        await audit(env, userId, "email_verified");
        return json({ ok: true });
      }
      if (req.method === "POST" && path === "/auth/request-reset") {
        const b = await bodyJson(req);
        const email = normalizeEmail(b?.email);
        if (!authConfig(env).email) return err(501, "email belum dikonfigurasi");
        const ip = clientIp(req);
        // Jawaban selalu 202 queued yang sama, ada/tidak ada akun,
        // kena limit atau tidak: bukan oracle enumerasi.
        if (email && await rateLimits(env, [
          [`reset:${email}:${ip}`, 5], [`reset-ip:${ip}`, 60],
          ["reset-global", 5000]])) {
          const user = await env.DB.prepare(
            "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
          if (user) await issueEmailToken(env, user, "reset");
        }
        return json({ ok: true, emailDelivery: "queued" }, 202);
      }
      if (req.method === "POST" && path === "/auth/reset") {
        const b = await bodyJson(req);
        if (!validNewPassword(b?.password))
          return err(400, "password tidak valid");
        const passwordHash = await hashPassword(b.password);
        const userId = await consumeEmailToken(env, b?.token, "reset");
        if (!userId) return err(400, "token tidak valid");
        // Reset membuktikan mailbox: email terverifikasi, semua
        // sesi dicabut, tautan Google dilepas (login Google
        // berikutnya menaut ulang ke email terverifikasi ini).
        // Sesi sync tersimpan tidak disentuh.
        await env.DB.batch([
          env.DB.prepare(
            "UPDATE users SET password_hash=?,email_verified_at=COALESCE(email_verified_at,?) WHERE id=?")
            .bind(passwordHash, nowSec(), userId),
          env.DB.prepare("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL")
            .bind(nowSec(), userId),
          env.DB.prepare("DELETE FROM identities WHERE user_id=?").bind(userId),
        ]);
        await audit(env, userId, "password_reset");
        return json({ ok: true });
      }
      if (req.method === "POST" && path === "/admin/premium/revoke")
        return await adminRevoke(req, env);

      const user = await requireUser(req, env);
      if (!user) return err(401, "belum masuk");
      if (req.method === "GET" && path === "/me")
        return json(mePayload(user, await entitlement(env, user.id)));
      if (req.method === "POST" && path === "/auth/logout") {
        await env.DB.prepare("UPDATE sessions SET revoked_at=? WHERE token_hash=?")
          .bind(nowSec(), user._token_hash).run();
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
      if (req.method === "PUT" && path === "/sync/session") return await syncPut(req, env, user);
      if (req.method === "GET" && path === "/sync/session") return await syncGet(env, user);
      if (req.method === "DELETE" && path === "/sync/session")
        return await syncDelete(req, env, user);
      if (req.method === "POST" && path === "/sync/session/empty-intent")
        return await syncEmptyIntent(req, env, user);
      if (req.method === "DELETE" && path === "/account") {
        if (!(await rateLimit(env, `account-delete:${user.id}`, 5)))
          return err(429, "terlalu sering");
        const b = await bodyJson(req).catch(() => null);
        if (!(await requireRecentAuth(env, user, b?.password))) return reauthErr();
        await env.DB.batch([
          env.DB.prepare("DELETE FROM sync_blobs WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM sync_state WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM sync_link_history WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM sync_empty_intents WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM sync_tombstones WHERE user_id=?").bind(user.id),
          env.DB.prepare("DELETE FROM email_tokens WHERE user_id=?").bind(user.id),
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
  async fetch(req, env, ctx) {
    maybeCleanup(env, ctx);
    try { return withCors(req, await handle(req, env)); }
    catch (e) {
      if (e instanceof HttpError) return withCors(req, err(e.status, e.code));
      return withCors(req, err(500, "kesalahan server"));
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(ensureSchema(env).then(() => retentionCleanup(env)));
  },
};
