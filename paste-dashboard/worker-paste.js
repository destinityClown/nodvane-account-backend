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
// Bentuk email hanya untuk bucket rate-limit kirim: alias plus
// (semua domain) dan titik Gmail menunjuk inbox yang sama, jadi
// membombardir alias tidak boleh mengalahkan batas per inbox.
// Identitas akun tetap email persis (normalizeEmail), bukan ini.
function normalizeEmailForRateLimit(email) {
  const e = normalizeEmail(email);
  if (!e) return null;
  const [local, domain] = e.split("@");
  let box = local.split("+")[0];
  let dom = domain;
  if (dom === "gmail.com" || dom === "googlemail.com") {
    box = box.replace(/\./g, "");
    dom = "gmail.com";
  }
  return box ? `${box}@${dom}` : e;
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
// Bermakna rekursif: junk bersarang ({a:{b:{}}}, [[]], " ",
// 0, false) BUKAN isi. Definisi dangkal lama menghitung
// {accounts:[{junk:{junk:{}}}]} sebagai sesi berisi, sehingga
// PUT junk melewati gerbang intent pengosongan dan menimpa
// save berisi tanpa re-auth. Kedalaman dibatasi: payload JSON
// dari JSON.parse tidak siklik, cap 32 cukup untuk sesi nyata
// dan menolak struktur absurd sebagai kosong (fail-closed ke
// gerbang destruktif, bukan ke penerimaan).
function meaningfulDeep(v, depth = 0) {
  if (v === null || v === undefined || v === false) return false;
  if (typeof v === "string") return v.trim() !== "";
  if (typeof v === "number") return Number.isFinite(v) && v !== 0;
  if (typeof v === "boolean") return v;
  if (depth >= 32) return false;
  if (Array.isArray(v)) return v.some((x) => meaningfulDeep(x, depth + 1));
  if (typeof v === "object")
    return Object.values(v).some((x) => meaningfulDeep(x, depth + 1));
  return false;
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
  // Elemen sesi/agent wajib objek berisi atau string tak-kosong:
  // [null]/[{}]/[""] adalah set kosong menyamar, bukan sesi, dan
  // tidak boleh melewati gerbang intent pengosongan.
  const validElement = (v) =>
    (typeof v === "string" && v.trim() !== "") ||
    (v !== null && typeof v === "object" && !Array.isArray(v) &&
      meaningfulDeep(v));
  if (!parsed.accounts.every(validElement)) return "payload sesi tidak valid";
  if (parsed.externalAgents !== undefined &&
      !parsed.externalAgents.every(validElement))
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
  // Mask BUKAN identitas (dua email bisa bermask sama): payload
  // berstamp mask tanpa ownerAccountId yang cocok ditolak di
  // semua cabang, tidak dicuci jadi milik akun bermask sama.
  if (parsed.ownerAccountId !== undefined &&
      (typeof parsed.ownerAccountId !== "string" ||
       (ownerAccountId && parsed.ownerAccountId !== ownerAccountId)))
    return "payload bukan milik akun ini";
  if (parsed.ownerEmailMasked !== undefined &&
      (typeof parsed.ownerEmailMasked !== "string" ||
       parsed.ownerAccountId === undefined ||
       (ownerEmailMasked && parsed.ownerEmailMasked !== ownerEmailMasked)))
    return "payload bukan milik akun ini";
  return null;
}
const meaningful = meaningfulDeep;
// premium/entitlement adalah stamp server (lihat syncPut):
// kunci klien dengan nama itu dibuang sebelum simpan dan tidak
// pernah membuat payload kosong terlihat berisi.
const SYNC_KNOWN_KEYS = new Set(["schemaVersion", "exportedAtMs", "sourcePlatform",
  "accounts", "externalAgents", "accountCookies", "profile", "profileReset",
  "ownerAccountId", "ownerEmailMasked", "premium", "entitlement",
  "isPremium"]);
// "Kosong" ketat untuk gerbang destruktif: tidak ada sesi Muse
// bermakna, agent eksternal bermakna, cookie bermakna, atau
// kunci tak dikenal berisi. Elemen [null]/[{}]/[""] tidak
// dihitung sesi. Profil SAJA (tanpa sesi/agent/cookie) juga
// kosong: menimpa save berisi dengan profil saja menghapus sesi
// tersimpan, jadi wajib intent+re-auth sama seperti set kosong.
// Profil tetap dilaporkan (hasProfile) untuk metadata/AAD.
const meaningfulElement = (v) => meaningfulDeep(v);
function syncPayloadCounts(parsed) {
  const profile = parsed?.profile && typeof parsed.profile === "object" &&
    !Array.isArray(parsed.profile) ? parsed.profile : {};
  const hasProfile = Object.values(profile).some(meaningful);
  const cookies = parsed?.accountCookies && typeof parsed.accountCookies === "object" &&
      !Array.isArray(parsed.accountCookies)
    ? Object.values(parsed.accountCookies).filter(meaningful).length : 0;
  const unknown = parsed && typeof parsed === "object"
    ? Object.entries(parsed).some(([k, v]) => !SYNC_KNOWN_KEYS.has(k) && meaningful(v))
    : false;
  const accounts = Array.isArray(parsed?.accounts)
    ? parsed.accounts.filter(meaningfulElement).length : 0;
  const externalAgents = Array.isArray(parsed?.externalAgents)
    ? parsed.externalAgents.filter(meaningfulElement).length : 0;
  return { accounts, externalAgents, hasProfile,
    empty: accounts === 0 && externalAgents === 0 && cookies === 0 &&
      !unknown };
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

// --- Provenance sesi: nilai identitas untuk fingerprint ---
// Stamp owner bisa dicopot penyerang yang memegang payload;
// identitas sesi Muse di dalam payload tidak bisa dicopot
// tanpa membuang sesinya sendiri. Server meng-hash nilai ini
// (sync_fingerprints) dan menolak PUT akun lain yang membawa
// identitas yang masih tersimpan berisi milik akun pertama,
// dideklarasikan klaimnya atau tidak. Hanya field identitas
// berentropi cukup (uuid/id/accountId/userId, >=8 karakter;
// email sengaja TIDAK dipakai: mudah ditebak = oracle) dan
// kunci accountCookies. Elemen string / tanpa field identitas
// memakai hash elemen utuh kanonis: salinan persis tertangkap,
// salinan yang diubah isinya tidak (batas jujur).
const FINGERPRINT_ID_KEYS = ["uuid", "id", "accountId", "userId",
  "account_id", "user_id"];
function canonicalJson(v, depth = 0) {
  if (v === null || typeof v !== "object" || depth >= 16)
    return JSON.stringify(v) ?? "null";
  if (Array.isArray(v))
    return `[${v.map((x) => canonicalJson(x, depth + 1)).join(",")}]`;
  return `{${Object.keys(v).sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k], depth + 1)}`)
    .join(",")}}`;
}
function syncFingerprintValues(parsed) {
  const out = new Set();
  const accounts = Array.isArray(parsed?.accounts) ? parsed.accounts : [];
  for (const el of accounts) {
    if (!meaningfulDeep(el)) continue;
    if (typeof el === "string") {
      if (el.trim().length >= 8) out.add(`str:${el.trim()}`);
      continue;
    }
    if (!el || typeof el !== "object" || Array.isArray(el)) continue;
    let found = false;
    for (const k of FINGERPRINT_ID_KEYS) {
      const v = el[k];
      if ((typeof v === "string" && v.trim().length >= 8) ||
          (typeof v === "number" && Number.isFinite(v) && v !== 0)) {
        out.add(`id:${String(v).trim()}`);
        found = true;
      }
    }
    if (!found) out.add(`el:${canonicalJson(el)}`);
  }
  const cookies = parsed?.accountCookies;
  if (cookies && typeof cookies === "object" && !Array.isArray(cookies)) {
    for (const [k, v] of Object.entries(cookies)) {
      if (k.trim().length >= 8 && meaningfulDeep(v))
        out.add(`id:${k.trim()}`);
    }
  }
  return [...out].slice(0, 128);
}

// Entitlement di payload adalah stamp server, bukan kata
// klien: field premium/entitlement buatan klien (termasuk di
// dalam profile) dibuang sebelum simpan; server menstempel
// status Premium sebenarnya dari baris entitlement. Prefs
// kosmetik Premium di profile tetap data klien — aplikasi
// wajib menggerbang tampilannya dengan status server ini,
// bukan dengan keberadaan prefs (kosmetik lokal tidak bisa
// dicegah server; lihat THREAT-MODEL).
function stripClientEntitlement(parsed) {
  if (!parsed || typeof parsed !== "object") return parsed;
  for (const k of ["premium", "entitlement", "isPremium",
    "premiumUntil", "graceUntil"])
    delete parsed[k];
  const profile = parsed.profile;
  if (profile && typeof profile === "object" && !Array.isArray(profile)) {
    for (const k of ["premium", "entitlement", "isPremium",
      "premiumUntil", "graceUntil"])
      delete profile[k];
  }
  return parsed;
}

// ADMIN_TOKEN kuat = entropi, bukan panjang: 32 karakter
// "aaaa…" / pola berulang / urutan monoton ditolak fail-closed
// sama seperti token hilang. Estimasi konservatif: entropi
// Shannon distribusi karakter x panjang wajib >=112 bit,
// >=12 karakter beda, tanpa periode pengulangan <=16 yang
// menutupi >90% token, tanpa larian monoton >70%. Token acak
// base64/hex 32+ dari generator lolos; frasa sandi manusia
// panjang bisa gagal — itu disengaja, pakai token acak.
function adminTokenStrong(token) {
  const t = typeof token === "string" ? token.trim() : "";
  if (t.length < 32 || t.length > 512) return false;
  const counts = new Map();
  for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  if (counts.size < 12) return false;
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / t.length;
    entropy -= p * Math.log2(p);
  }
  if (entropy * t.length < 112) return false;
  for (let period = 1; period <= 16 && period < t.length; period++) {
    let same = 0;
    for (let i = period; i < t.length; i++)
      if (t[i] === t[i - period]) same++;
    if (same / (t.length - period) > 0.9) return false;
  }
  let mono = 0;
  for (let i = 1; i < t.length; i++) {
    const d = t.charCodeAt(i) - t.charCodeAt(i - 1);
    if (d === 1 || d === -1) mono++;
  }
  if (mono / (t.length - 1) > 0.7) return false;
  return true;
}

// Bucket rate-limit per IP: IPv6 dirotasi bebas di dalam /64
// (privacy address), jadi bucket IPv6 adalah prefiks /64-nya,
// bukan alamat penuh. IPv4 tetap alamat penuh (bucket /24
// akan mengunci tetangga NAT). IPv4-mapped IPv6 dinormalkan
// ke IPv4-nya. Bukan IP sah = "unknown" satu bucket bersama.
function normalizeIpForRateLimit(ip) {
  const t = String(ip ?? "").trim().toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) {
    return t.split(".").every((o) => Number(o) <= 255) ? t : "unknown";
  }
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(t);
  if (mapped) return normalizeIpForRateLimit(mapped[1]);
  if (!/^[0-9a-f:]+$/.test(t) || !t.includes(":")) return "unknown";
  const halves = t.split("::");
  if (halves.length > 2) return "unknown";
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && head.length !== 8) return "unknown";
  if (head.length + tail.length > 8) return "unknown";
  const groups = [...head,
    ...Array(8 - head.length - tail.length).fill("0"), ...tail];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return "unknown";
  return groups.slice(0, 4)
    .map((g) => parseInt(g, 16).toString(16)).join(":") + "::/64";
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
// 0.8.56 (serang ulang 0.8.55): entitlement webhook terikat token
// transisi batch sendiri (duplicate konkuren idempoten); klaim
// basis dinilai semua cabang + respons seragam; stamp mask-only
// ditolak; kosong ketat (null/profil-saja); GET nilai generasi +
// tombstone; auth_epoch anti race login-vs-reset; rate limit
// verify/reset; tanpa bucket global pengunci; ADMIN_TOKEN >=32
// fail-closed; token email klaim atomik + alias bucket; kirim
// email async anti enumerasi timing; DELETE sync CAS wajib;
// save kosong pemilik tidak memblokir klaim.
// 0.8.57 (serang ulang 0.8.56, lane backend): race refund vs
// webhook (baca versi dulu); klaim alias inbox + fingerprint
// provenance sesi (strip stamp/tanpa klaim tetap tertangkap
// bila pemilik sudah menyimpan); meaningful rekursif (junk
// bersarang = kosong); PUT menyusut/recovery wajib re-auth
// (password atau Google segar, akun Google-only tidak macet);
// tombstone/blob mati beda-link bisa diganti/dihapus jalur
// server; bucket login-email pengunci korban dicabut; tulisan
// destruktif terikat sesi+auth_epoch atomik (in-flight reset
// tidak selamat); ADMIN_TOKEN dinilai entropi + respons
// konfigurasi seragam; bucket klaim per target/IP + klaim
// payload kosong diabaikan (oracle dipersempit); bucket IP
// IPv6 per /64; entitlement payload stamp server.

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
        // 0.8.57: provenance fingerprint identitas sesi Muse
        // (hash saja) per pemilik save berisi.
        "CREATE TABLE IF NOT EXISTS sync_fingerprints(fingerprint TEXT PRIMARY KEY,user_id TEXT NOT NULL,updated_at INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_sync_fingerprints_user ON sync_fingerprints(user_id)",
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
        // 0.8.56: epoch autentikasi (race login-vs-reset), token
        // transisi webhook (duplicate konkuren), penanda save
        // kosong (klaim basis tidak diblokir save kosong).
        "ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE sessions ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE orders ADD COLUMN fulfil_token TEXT",
        "ALTER TABLE sync_blobs ADD COLUMN empty INTEGER NOT NULL DEFAULT 0",
        // 0.8.57: inbox ternormalisasi (alias plus/titik Gmail)
        // untuk klaim basis: alias pemilik tidak meloloskan klaim.
        "ALTER TABLE users ADD COLUMN email_inbox TEXT",
      ]) { try { await env.DB.prepare(sql).run(); } catch {} }
      // Backfill penanda kosong dari metadata aad:3 server-stamped
      // (empty=true persis; profil-saja lama tidak ditebak karena
      // cookie tidak tercatat di metadata lama).
      try { await env.DB.prepare(
        "UPDATE sync_blobs SET empty=1 WHERE empty=0 " +
        "AND json_valid(metadata) AND json_extract(metadata,'$.aad')=3 " +
        "AND json_extract(metadata,'$.empty')=1").run(); } catch {}
      // Backfill email_inbox baris lama (JS: normalisasi alias
      // tidak bisa dinyatakan persis di SQL). Sekali per baris;
      // baris baru menulisnya saat INSERT.
      try {
        for (let page = 0; page < 20; page++) {
          const rows = await env.DB.prepare(
            "SELECT id,email FROM users WHERE email_inbox IS NULL " +
            "AND deleted_at IS NULL LIMIT 5000").all();
          const list = rows.results ?? rows;
          for (const row of list) {
            await env.DB.prepare(
              "UPDATE users SET email_inbox=? WHERE id=? AND email_inbox IS NULL")
              .bind(normalizeEmailForRateLimit(row.email) ?? row.email, row.id)
              .run();
          }
          if (list.length < 5000) break;
        }
      } catch {}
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
  // Hanya untuk bucket rate-limit: IPv6 dinormalkan ke /64
  // (rotasi privacy address tidak mengalahkan bucket per IP),
  // IPv4 alamat penuh, selain itu satu bucket "unknown".
  return normalizeIpForRateLimit(req.headers.get("cf-connecting-ip") ?? "");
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
// Berlapis spesifik, berhenti di lapisan pertama yang habis:
// penyerang mengunci bucket-nya sendiri, bukan korban (per
// email+IP, bukan per email saja). Bucket global pra-autentikasi
// sengaja tidak ada: itu tuas DoS untuk mengunci semua user.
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
// Sesi hanya lahir bila auth_epoch masih sama dengan saat
// kredensial diverifikasi: reset/verify yang mendarat di tengah
// login menaikkan epoch, jadi sesi password-lama tidak bisa
// selamat dari pencabutan. Null = kalah race, login ditolak.
async function createSession(env, userId, authEpoch = 0) {
  const token = randomToken(32);
  const at = nowSec();
  const res = await env.DB.prepare(
    "INSERT INTO sessions(token_hash,user_id,created_at,expires_at,auth_at,last_seen_at,auth_epoch) " +
    "SELECT ?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=? " +
    "AND COALESCE(auth_epoch,0)=? AND deleted_at IS NULL)"
  ).bind(await sha256Hex(token), userId, at, at + SESSION_DAYS * 86400,
    at, at, authEpoch ?? 0, userId, authEpoch ?? 0).run();
  return changesOf(res) === 1 ? token : null;
}
async function requireUser(req, env) {
  const auth = req.headers.get("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return null;
  const at = nowSec();
  const row = await env.DB.prepare(
    "SELECT u.*,s.token_hash AS _token_hash,s.auth_at AS _auth_at," +
    "s.last_seen_at AS _last_seen,s.created_at AS _session_created," +
    "COALESCE(s.auth_epoch,0) AS _auth_epoch " +
    "FROM sessions s JOIN users u ON u.id=s.user_id " +
    "WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? " +
    "AND COALESCE(s.last_seen_at,s.created_at)>? AND u.deleted_at IS NULL " +
    "AND COALESCE(s.auth_epoch,0)=COALESCE(u.auth_epoch,0)"
  ).bind(await sha256Hex(auth.slice(7)), at, at - SESSION_IDLE_DAYS * 86400).first();
  if (!row) return null;
  // Sentuh last_seen maks sekali per jam: idle timeout nyata
  // tanpa write amplification tiap request.
  if (!row._last_seen || row._last_seen < at - 3600) {
    await env.DB.prepare(
      "UPDATE sessions SET last_seen_at=? WHERE token_hash=? AND revoked_at IS NULL")
      .bind(at, row._token_hash).run().catch(() => {});
    row._last_seen = at;
  }
  return row;
}
// Guard sesi atomik untuk tulisan destruktif/berisi: sesi yang
// dicabut reset/verify (auth_epoch naik) di tengah request
// in-flight tidak boleh menyelesaikan tulisannya sesudah
// pencabutan. Dinilai di pernyataan tulis itu sendiri, bukan
// hanya requireUser di awal handler. Bind: token_hash, user_id,
// nowSec. (Batch D1 transaksional, tetapi guard gagal tidak
// me-rollback pernyataan lain di batch yang sama — tiap
// pernyataan destruktif wajib membawa guard-nya sendiri.)
const SESSION_GUARD_SQL =
  "EXISTS(SELECT 1 FROM sessions s JOIN users u2 ON u2.id=s.user_id " +
  "WHERE s.token_hash=? AND s.user_id=? AND s.revoked_at IS NULL " +
  "AND s.expires_at>? AND u2.deleted_at IS NULL " +
  "AND COALESCE(s.auth_epoch,0)=COALESCE(u2.auth_epoch,0))";
const sessionGuardBinds = (user) => [user._token_hash, user.id, nowSec()];

// Aksi destruktif wajib autentikasi segar: login dalam 30 menit
// terakhir, atau password akun ini dikirim ulang di body.
// Re-auth segar: login <=30 menit, password akun ini, ATAU ID
// token Google segar milik akun ini (body googleIdToken +
// nonce bila dipakai). Jalur Google menutup macet akun
// Google-only: tanpa password, aksi destruktif sesudah 30
// menit dulu mustahil selamanya. Token Google re-auth sekali
// pakai (replay table yang sama dengan login).
const googleFromBody = (b) => typeof b?.googleIdToken === "string"
  ? { idToken: b.googleIdToken, nonce: b?.nonce ?? null } : null;
async function requireRecentAuth(env, user, password, google = null) {
  const at = nowSec();
  if (user._auth_at && at - user._auth_at <= REAUTH_WINDOW_SEC) return true;
  const markFresh = async () => {
    const res = await env.DB.prepare(
      "UPDATE sessions SET auth_at=?,last_seen_at=? WHERE token_hash=? " +
      "AND revoked_at IS NULL AND COALESCE(auth_epoch,0)=" +
      "(SELECT COALESCE(auth_epoch,0) FROM users WHERE id=?)")
      .bind(at, at, user._token_hash, user.id).run();
    if (changesOf(res) !== 1) return false;
    user._auth_at = at;
    return true;
  };
  if (typeof password === "string" && password.length <= PASSWORD_MAX_LENGTH &&
      user.password_hash && await verifyPassword(password, user.password_hash))
    return markFresh();
  if (google && env.GOOGLE_CLIENT_ID) {
    const verified = await verifyGoogleIdToken(env, google.idToken, google.nonce);
    if (verified.ok) {
      const ident = await env.DB.prepare(
        "SELECT user_id FROM identities WHERE provider='google' AND subject=?")
        .bind(verified.payload.sub).first();
      const email = normalizeEmail(verified.payload.email);
      if (ident?.user_id === user.id || (!ident && email === user.email))
        return markFresh();
    }
  }
  return false;
}
async function entitlement(env, userId) {
  return env.DB.prepare("SELECT * FROM entitlements WHERE user_id=?").bind(userId).first();
}
async function mePayload(env, user, ent) {
  // Kontrak app 0.8.57: hasPassword/authProvider menentukan
  // jalur reauth destruktif (password vs masuk Google ulang).
  // authProvider google hanya bila identity Google tertaut;
  // akun email+password tanpa identity = email.
  const ident = await env.DB.prepare(
    "SELECT provider FROM identities WHERE user_id=? AND provider='google'")
    .bind(user.id).first().catch(() => null);
  return { accountId: user.id, email: user.email, emailMasked: maskEmail(user.email), emailVerified: !!user.email_verified_at,
    hasPassword: Boolean(user.password_hash),
    authProvider: ident ? "google" : "email",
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
async function issueEmailToken(env, user, purpose, ctx = null) {
  const at = nowSec();
  const token = randomToken(24);
  const tokenHash = await sha256Hex(token);
  // Klaim slot cooldown atomik satu pernyataan: INSERT hanya
  // bila tidak ada token segar yang masih hidup. Burst konkuren
  // tidak bisa sama-sama lolos cek-lalu-tulis lalu saling
  // membatalkan kode di mailbox pemilik; hanya satu yang menang,
  // sisanya throttled tanpa menyentuh token pemenang.
  const claimed = await env.DB.prepare(
    "INSERT INTO email_tokens(token_hash,user_id,purpose,expires_at,created_at) " +
    "SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM email_tokens " +
    "WHERE user_id=? AND purpose=? AND used_at IS NULL AND expires_at>? " +
    "AND COALESCE(created_at,0)>?)"
  ).bind(tokenHash, user.id, purpose, at + EMAIL_TOKEN_TTL_SEC, at,
    user.id, purpose, at, at - EMAIL_TOKEN_REISSUE_COOLDOWN_SEC).run();
  if (changesOf(claimed) !== 1) return { throttled: true };
  // Gabungan register+reset: maks 5 email token per inbox per
  // jam; alias plus/titik Gmail dihitung inbox yang sama.
  const inbox = normalizeEmailForRateLimit(user.email) ?? user.email;
  if (!(await rateLimit(env, `email-send:${inbox}`, 5))) {
    // Token ini belum terkirim ke siapa pun: batalkan klaimnya
    // supaya cooldown tidak mengunci penerbitan berikutnya.
    await env.DB.prepare(
      "UPDATE email_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL")
      .bind(at, tokenHash).run();
    return { throttled: true };
  }
  // Token lama (lewat cooldown) baru dibatalkan sesudah klaim
  // pemenang pasti; token pemenang sendiri tidak disentuh.
  await env.DB.prepare(
    "UPDATE email_tokens SET used_at=? WHERE user_id=? AND purpose=? " +
    "AND used_at IS NULL AND token_hash<>?")
    .bind(at, user.id, purpose, tokenHash).run();
  // Kirim async bila ctx tersedia: waktu respons register/reset
  // tidak membocorkan ada/tidaknya akun lewat latensi penyedia
  // email. Tanpa ctx (tes lokal) kirim ditunggu seperti biasa.
  if (ctx?.waitUntil) {
    ctx.waitUntil(sendEmailToken(env, user.email, purpose, token)
      .catch(() => {}));
    return { queued: true };
  }
  return sendEmailToken(env, user.email, purpose, token);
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

async function register(req, env, ctx = null) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || !validNewPassword(b?.password))
    return err(400, "email/password tidak valid");
  const ip = clientIp(req);
  // Tanpa bucket global: kuota global yang dihitung sebelum
  // autentikasi adalah tuas DoS untuk mengunci semua user.
  // Batas spesifik inbox+IP dan per-IP tetap berlaku.
  const inbox = normalizeEmailForRateLimit(email) ?? email;
  if (!(await rateLimits(env, [
    [`register:${inbox}:${ip}`, 5], [`register-ip:${ip}`, 60]])))
    return err(429, "terlalu sering");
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
        "INSERT INTO users(id,email,password_hash,created_at,email_inbox) VALUES(?,?,?,?,?)"
      ).bind(user.id, email, passwordHash, nowSec(), inbox).run();
      await issueEmailToken(env, user, "verify", ctx);
      await audit(env, user.id, "register");
      // Selalu "queued" yang sama di semua jalur 202: status
      // kirim nyata tidak membedakan akun baru/lama/terverifikasi.
      return json({ ok: true, emailDelivery: "queued" }, 202);
    } catch {
      // Race register bersamaan: yang kalah memperlakukan baris
      // pemenang seperti akun yang sudah ada, bukan 500.
      existing = await findExisting();
      if (!existing) throw new HttpError(500, "kesalahan server");
    }
  }
  if (!existing.email_verified_at) {
    // Password TIDAK ditimpa; hanya kode verifikasi ke mailbox.
    await issueEmailToken(env, existing, "verify", ctx);
    return json({ ok: true, emailDelivery: "queued" }, 202);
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
  // Anti-lockout: batas ketat per email+IP dan per IP (/64 untuk
  // IPv6). Bucket per email saja DICABUT (0.8.57): penyerang
  // terdistribusi mengisinya 100/jam lalu korban terkunci dari
  // IP-nya sendiri walau password benar. Sisa risiko jujur:
  // tebakan terdistribusi banyak IP hanya dibatasi per IP +
  // PBKDF2; tidak ada bucket yang mengunci korban.
  if (!(await rateLimits(env, [
    [`login:${email}:${ip}`, 10], [`login-ip:${ip}`, 100]])))
    return err(429, "terlalu sering");
  const user = await env.DB.prepare(
    "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
  // PBKDF2 selalu jalan, termasuk email tak dikenal / akun Google
  // saja: status + waktu tidak membedakan keberadaan akun.
  const ok = await verifyPassword(b.password, user?.password_hash ?? DUMMY_PASSWORD_HASH);
  if (!user?.password_hash || !ok) return err(401, "email atau password salah");
  if (!user.email_verified_at) return err(403, "email belum diverifikasi");
  const token = await createSession(env, user.id, user.auth_epoch ?? 0);
  if (!token) return err(401, "email atau password salah");
  await audit(env, user.id, "login_email");
  return json({ token, ...(await mePayload(env, user, await entitlement(env, user.id))) });
}

// Verifikasi ID token Google RS256 terhadap JWKS Google. aud wajib
// GOOGLE_CLIENT_ID owner; tanpa itu endpoint tertutup.
let jwksCache = { clientId: null, at: 0, keys: [] };
let jwksUnknownKidRefreshAt = 0;
// Verifikasi ID token Google bersama login + re-auth
// destruktif: klaim, JWKS/rotasi kid, tanda tangan RS256, dan
// konsumsi sekali pakai (replay) persis sama di kedua jalur.
// {ok:true,payload} atau {ok:false,status,code}.
async function verifyGoogleIdToken(env, idToken, nonce = null) {
  const fail = (status, code) => ({ ok: false, status, code });
  if (typeof idToken !== "string" || idToken.length > 8192)
    return fail(400, "token tidak valid");
  const parts = idToken.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) return fail(400, "token tidak valid");
  const dec = (s) => JSON.parse(new TextDecoder().decode(base64UrlDecode(s)));
  let header, payload;
  try { header = dec(parts[0]); payload = dec(parts[1]); } catch { return fail(400, "token tidak valid"); }
  if (!validateGoogleClaims(header, payload, env.GOOGLE_CLIENT_ID, nowSec(), nonce ?? null))
    return fail(401, "token ditolak");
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
    if (!(await fetchJwks())) return fail(502, "jwks google gagal");
    refreshed = true;
  }
  let jwk = jwksCache.keys.find((k) => k?.kid === header.kid);
  if (!jwk && !refreshed) {
    if (Date.now() - jwksUnknownKidRefreshAt < 300e3)
      return fail(401, "kunci google tidak dikenal");
    jwksUnknownKidRefreshAt = Date.now();
    if (!(await fetchJwks())) return fail(502, "jwks google gagal");
    jwk = jwksCache.keys.find((k) => k?.kid === header.kid);
  }
  if (!jwk) return fail(401, "kunci google tidak dikenal");
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("jwk", jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key,
      base64UrlDecode(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  } catch { return fail(401, "tanda tangan google tidak valid"); }
  if (!ok) return fail(401, "tanda tangan google tidak valid");
  // ID token sekali pakai: token bocor yang sudah dipakai sah
  // tidak bisa di-replay sampai exp.
  try {
    await env.DB.prepare(
      "INSERT INTO google_token_replays(token_hash,expires_at) VALUES(?,?)"
    ).bind(await sha256Hex(idToken), payload.exp).run();
  } catch { return fail(401, "token ditolak"); }
  return { ok: true, payload };
}
async function googleLogin(req, env) {
  if (!env.GOOGLE_CLIENT_ID) return err(501, "google belum dikonfigurasi");
  const ip = clientIp(req);
  if (!(await rateLimits(env, [[`google-ip:${ip}`, 120]])))
    return err(429, "terlalu sering");
  const b = await bodyJson(req);
  const verified = await verifyGoogleIdToken(env, b?.idToken, b?.nonce ?? null);
  if (!verified.ok) return err(verified.status, verified.code);
  const payload = verified.payload;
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
      // awal yang belum terbukti pemiliknya dihapus, sesi lama
      // dicabut + epoch naik, lalu ditaut.
      const claimed = await env.DB.prepare(
        "UPDATE users SET email_verified_at=?,password_hash=NULL," +
        "auth_epoch=COALESCE(auth_epoch,0)+1 WHERE id=? RETURNING auth_epoch")
        .bind(nowSec(), user.id).first();
      await env.DB.prepare(
        "UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL")
        .bind(nowSec(), user.id).run();
      user.email_verified_at = nowSec();
      user.password_hash = null;
      user.auth_epoch = claimed?.auth_epoch ?? (user.auth_epoch ?? 0) + 1;
    }
    if (!user) {
      user = { id: randomId(), email, email_verified_at: nowSec() };
      try {
        await env.DB.prepare(
          "INSERT INTO users(id,email,email_verified_at,created_at,email_inbox) VALUES(?,?,?,?,?)"
        ).bind(user.id, email, nowSec(), nowSec(),
          normalizeEmailForRateLimit(email) ?? email).run();
      } catch {
        // Race buat akun email sama: pakai baris pemenang.
        user = await env.DB.prepare(
          "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
        if (!user) throw new HttpError(500, "kesalahan server");
        if (!user.email_verified_at) {
          const claimed = await env.DB.prepare(
            "UPDATE users SET email_verified_at=?,password_hash=NULL," +
            "auth_epoch=COALESCE(auth_epoch,0)+1 WHERE id=? RETURNING auth_epoch")
            .bind(nowSec(), user.id).first();
          await env.DB.prepare(
            "UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL")
            .bind(nowSec(), user.id).run();
          user.email_verified_at = nowSec();
          user.password_hash = null;
          user.auth_epoch = claimed?.auth_epoch ?? (user.auth_epoch ?? 0) + 1;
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
  const token = await createSession(env, user.id, user.auth_epoch ?? 0);
  if (!token) return err(401, "token ditolak");
  await audit(env, user.id, "login_google");
  return json({ token, ...(await mePayload(env, user, await entitlement(env, user.id))) });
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
  if (!planConfig(env, plan.id).ready || !base)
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
  // Satu link payable per user: pending plan LAIN ditutup supaya
  // link lama tidak bisa dibayar sesudah plan ini aktif (dobel
  // bayar tanpa tambahan entitlement).
  await env.DB.prepare(
    "UPDATE orders SET status='expired' WHERE user_id=? AND plan<>? " +
    `AND status='pending' AND ${SESSION_GUARD_SQL}`)
    .bind(user.id, plan.id, ...sessionGuardBinds(user)).run();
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
    "UPDATE orders SET status='expired' WHERE id=? AND status='pending' " +
    `AND ${SESSION_GUARD_SQL}`)
    .bind(pending.id, ...sessionGuardBinds(user)).run();
  if (!(await rateLimit(env, `checkout:${user.id}`, 20))) return err(429, "terlalu sering");
  const orderId = randomToken(18);
  try {
    const inserted = await env.DB.prepare(
      "INSERT INTO orders(id,user_id,plan,price_idr,created_at) " +
      `SELECT ?,?,?,?,? WHERE ${SESSION_GUARD_SQL}`
    ).bind(orderId, user.id, plan.id, plan.priceIdr, nowSec(),
      ...sessionGuardBinds(user)).run();
    // Sesi dicabut reset di tengah checkout: order tidak lahir.
    if (changesOf(inserted) !== 1) return err(401, "belum masuk");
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
  // Tanpa bucket global: flood pihak ketiga tidak boleh membuat
  // webhook Lynk sah kena 429. Per-IP tetap membatasi banjir.
  if (!(await rateLimits(env, [[`webhook-ip:${ip}`, 3000]])))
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
  // Record tidak pernah menurunkan 'applied': duplicate/rejected
  // konkuren sesudah aktivasi tidak merusak dedup/audit. Baris
  // 'rejected' boleh naik (delivery ulang yang kini sah).
  const record = (result) => env.DB.prepare(
    "INSERT INTO payment_events(message_id,order_id,event,result,received_at) VALUES(?,?,?,?,?) " +
    "ON CONFLICT(message_id) DO UPDATE SET order_id=excluded.order_id,event=excluded.event," +
    "result=excluded.result,received_at=excluded.received_at " +
    "WHERE payment_events.result='rejected'"
  ).bind(String(p.messageId), order?.id ?? null, p.event, result, nowSec()).run();
  if (!order) { await record("rejected"); return reply("rejected_order", err(422, "order tidak dikenal")); }
  if (p.event === "payment.expired") {
    // Hanya transisi pending->expired milik batch ini yang
    // tercatat applied; order yang sudah paid = duplicate.
    const res = await env.DB.prepare(
      "UPDATE orders SET status='expired' WHERE id=? AND status='pending'")
      .bind(order.id).run();
    if (changesOf(res) === 1 || order.status === "expired") {
      await record("applied");
      return reply("expired_applied", json({ ok: true }));
    }
    await record("duplicate");
    return reply("duplicate", json({ ok: true, duplicate: true }));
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
  // Token transisi acak per request: entitlement hanya lahir
  // bila batch INI yang memenangkan pending->paid (tokennya yang
  // tertulis di order). Duplicate konkuren yang UPDATE-nya 0
  // baris tidak lolos guard walau order sudah paid+ref sama,
  // jadi satu pembayaran tidak menumpuk berkali-kali.
  const fulfilToken = randomToken(24);
  const results = await env.DB.batch([
    env.DB.prepare(
      "UPDATE orders SET status='paid',lynk_ref_id=?,paid_at=?,fulfil_token=? " +
      "WHERE id=? AND status='pending' AND EXISTS(SELECT 1 FROM users " +
      "WHERE id=orders.user_id AND deleted_at IS NULL)")
      .bind(String(p.refId), paidAt, fulfilToken, order.id),
    // Stacking di SQL agar dua monthly bersamaan (order beda)
    // tidak saling menimpa. version naik untuk CAS refund.
    env.DB.prepare(
      "INSERT INTO entitlements(user_id,plan,premium_until,revoked_at,revoke_reason,updated_at,version) " +
      "SELECT ?,?,?,NULL,NULL,?,1 WHERE EXISTS(SELECT 1 FROM orders WHERE id=? AND status='paid' AND fulfil_token=?) " +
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
      order.id, fulfilToken, paidAt),
    // Permanen aktif: pending bulanan lama ditutup di transaksi
    // yang sama, linknya tidak bisa dibayar dobel sesudah ini.
    env.DB.prepare(
      "UPDATE orders SET status='expired' WHERE user_id=? AND plan='monthly' " +
      "AND status='pending' AND ?='permanent' AND EXISTS(SELECT 1 FROM orders " +
      "WHERE id=? AND status='paid' AND fulfil_token=?)")
      .bind(order.user_id, order.plan, order.id, fulfilToken),
    env.DB.prepare(
      "INSERT INTO payment_events(message_id,order_id,event,result,received_at) " +
      "SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM orders " +
      "WHERE id=? AND status='paid' AND fulfil_token=?) " +
      "ON CONFLICT(message_id) DO UPDATE SET order_id=excluded.order_id,event=excluded.event," +
      "result=excluded.result,received_at=excluded.received_at " +
      "WHERE payment_events.result='rejected'"
    ).bind(String(p.messageId), order.id, p.event, "applied", nowSec(),
      order.id, fulfilToken),
  ]);
  if (changesOf(results?.[0]) !== 1) {
    // Kalah race: order yang kini paid = duplicate idempoten
    // (200, tanpa entitlement tambahan); selain itu ditolak.
    // Record tidak menimpa 'applied' milik pemenang.
    const nowOrder = await env.DB.prepare(
      "SELECT status FROM orders WHERE id=?").bind(order.id).first();
    if (nowOrder?.status === "paid") {
      await record("duplicate");
      return reply("duplicate", json({ ok: true, duplicate: true }));
    }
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
// Klaim basis lokal: PUT boleh membawa claimOwnerEmail (email
// penuh pemilik basis lama, bukan tersamar) dan dinilai di semua
// cabang (INSERT maupun UPDATE), atomik di pernyataan tulis:
// save pemilik berisi yang dibuat di tengah tetap menang dan
// PUT klaim ditolak 409 seragam "versi sesi berubah" (bukan
// oracle). Save kosong pemilik tidak memblokir. Tidak ada
// endpoint owner-check oracle.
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
    // Generasi TIDAK direkonsiliasi naik dari blob_version: blob
    // lama yang muncul lagi (restore parsial) sesudah DELETE
    // harus kalah dari generasi, bukan menghidupkan generasi ke
    // versinya. Baris state yang belum ada diinisialisasi dari
    // blob hidup di atas (migrasi pertama).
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

// Save pemilik lama yang memblokir klaim basis: hanya save
// BERISI. Save kosong (set kosong akun kedua / profil-saja,
// penanda empty server atau metadata aad:3 empty) tidak
// memblokir pewarisan. Legacy tak terbaca tetap memblokir
// (isinya tidak bisa dibuktikan kosong, fail-closed).
// Pemilik dicocokkan per INBOX ternormalisasi (alias plus /
// titik Gmail = inbox sama): mengklaim dengan alias pemilik
// tidak meloloskan klaim. Bind: claimInbox, userId.
const CLAIM_BLOCK_SQL =
  "EXISTS(SELECT 1 FROM users u JOIN sync_blobs sb ON sb.user_id=u.id " +
  "WHERE COALESCE(u.email_inbox,u.email)=? AND u.id<>? " +
  "AND u.deleted_at IS NULL " +
  "AND COALESCE(sb.empty,0)=0 AND NOT (CASE WHEN json_valid(sb.metadata) " +
  "THEN COALESCE(json_extract(sb.metadata,'$.aad')=3 AND " +
  "json_extract(sb.metadata,'$.empty')=1,0) ELSE 0 END))";
async function claimBlocked(env, claimInbox, userId) {
  if (!claimInbox) return false;
  const row = await env.DB.prepare(`SELECT 1 AS x WHERE ${CLAIM_BLOCK_SQL}`)
    .bind(claimInbox, userId).first();
  return Boolean(row);
}
// Klaim accountId pemilik lama (0.8.59): klaim di HP bisa
// accountId lama tanpa email penuh tersimpan (era klaim
// accountId saja). Dinilai persis klaim email: pemilik hidup
// dengan save berisi memblokir atomik; pemilik sudah tidak
// ada (database dihapus), save kosong, atau sudah unlink =
// klaim dilepas, Gmail pertama apa pun menerima basis lokal.
// Bind: claimAccountId, userId.
const CLAIM_ID_BLOCK_SQL =
  "EXISTS(SELECT 1 FROM users u JOIN sync_blobs sb ON sb.user_id=u.id " +
  "WHERE u.id=? AND u.id<>? AND u.deleted_at IS NULL " +
  "AND COALESCE(sb.empty,0)=0 AND NOT (CASE WHEN json_valid(sb.metadata) " +
  "THEN COALESCE(json_extract(sb.metadata,'$.aad')=3 AND " +
  "json_extract(sb.metadata,'$.empty')=1,0) ELSE 0 END))";
async function claimIdBlocked(env, claimAccountId, userId) {
  if (!claimAccountId) return false;
  const row = await env.DB.prepare(
    `SELECT 1 AS x WHERE ${CLAIM_ID_BLOCK_SQL}`)
    .bind(claimAccountId, userId).first();
  return Boolean(row);
}
// Provenance fingerprint: identitas sesi yang masih tersimpan
// berisi milik akun lain memblokir PUT ini walau stamp dicopot
// dan klaim tidak dideklarasikan (laundering). Bind: hash...,
// userId. Fingerprint basi milik akun yang save-nya sudah
// kosong/terhapus tidak memblokir (pewarisan sesudah unlink).
const fingerprintBlockSql = (n) => n === 0 ? "" :
  " AND NOT EXISTS(SELECT 1 FROM sync_fingerprints f " +
  "JOIN users fu ON fu.id=f.user_id " +
  "JOIN sync_blobs fsb ON fsb.user_id=f.user_id " +
  `WHERE f.fingerprint IN (${Array(n).fill("?").join(",")}) ` +
  "AND f.user_id<>? AND fu.deleted_at IS NULL " +
  "AND COALESCE(fsb.empty,0)=0 AND NOT (CASE WHEN json_valid(fsb.metadata) " +
  "THEN COALESCE(json_extract(fsb.metadata,'$.aad')=3 AND " +
  "json_extract(fsb.metadata,'$.empty')=1,0) ELSE 0 END))";
async function fingerprintBlocked(env, hashes, userId) {
  if (!hashes.length) return false;
  const row = await env.DB.prepare(
    `SELECT 1 AS x WHERE 1=1${fingerprintBlockSql(hashes.length)
      .replace(" AND NOT EXISTS", " AND EXISTS")}`)
    .bind(...hashes, userId).first();
  return Boolean(row);
}
// Konflik PUT seragam: klaim/fingerprint gagal tidak bisa
// dibedakan dari konflik versi biasa (oracle keberadaan save
// ditutup sejauh respons; sisa oracle sukses/gagal dibatasi
// bucket klaim per akun/target/IP).
const syncVersionConflict = (generation) =>
  json({ error: "versi sesi berubah", blobVersion: generation }, 409);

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
  // identitas dan ditolak; klaim atas inbox sendiri (termasuk
  // alias sendiri) tidak berarti.
  let claimOwner = null;
  if (b?.claimOwnerEmail !== undefined && b.claimOwnerEmail !== null) {
    claimOwner = normalizeEmail(b.claimOwnerEmail);
    if (!claimOwner || String(b.claimOwnerEmail).includes("*"))
      return err(400, "claimOwnerEmail tidak valid");
    if (claimOwner === user.email) claimOwner = null;
  }
  let claimOwnerId = null;
  if (b?.claimOwnerAccountId !== undefined &&
      b.claimOwnerAccountId !== null) {
    const raw = String(b.claimOwnerAccountId).trim();
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(raw) || raw.includes("@"))
      return err(400, "claimOwnerAccountId tidak valid");
    if (raw !== user.id) claimOwnerId = raw;
  }
  const intentToken = typeof b?.emptyIntentToken === "string" &&
    b.emptyIntentToken.length >= 16 && b.emptyIntentToken.length <= 128
    ? b.emptyIntentToken : null;
  const key = parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY);
  if (!key) return err(503, "sync belum tersedia");
  // Server menstempel owner + entitlement dari sesi/baris
  // entitlement; stamp klien yang cocok ditimpa, yang tidak
  // cocok sudah ditolak validateSyncPayload, field premium
  // buatan klien dibuang (prefs kosmetik Premium digerbang
  // aplikasi dengan stamp server ini, bukan kata payload).
  const parsed = stripClientEntitlement(JSON.parse(b.payload));
  const counts = syncPayloadCounts(parsed);
  parsed.ownerAccountId = user.id;
  parsed.ownerEmailMasked = maskEmail(user.email);
  parsed.premium = premiumStatus(await entitlement(env, user.id));
  const stampedPayload = JSON.stringify(parsed);
  const state = await ensureSyncState(env, user.id);
  const generation = state?.generation ?? 0;
  const existing = await env.DB.prepare(
    "SELECT ciphertext,metadata,blob_version FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  // Klaim hanya dinilai untuk payload BERISI: klaim payload
  // kosong tidak mewariskan apa pun dan hanya jadi oracle
  // keberadaan save pemilik, jadi diabaikan. Payload berisi
  // dinilai di SEMUA cabang (INSERT maupun UPDATE): PUT kosong
  // dulu lalu PUT basis orang lain tidak mencuci klaim.
  // Bucket per akun + per target inbox + per IP membatasi
  // probing oracle walau akun penyerang berganti-ganti.
  let claimInbox = null;
  if (claimOwner && !counts.empty) {
    claimInbox = normalizeEmailForRateLimit(claimOwner) ?? claimOwner;
    const ownInbox = normalizeEmailForRateLimit(user.email) ?? user.email;
    if (claimInbox === ownInbox) claimInbox = null;
  }
  const claimId = claimOwnerId && !counts.empty ? claimOwnerId : null;
  if (claimInbox || claimId) {
    if (!(await rateLimits(env, [
      [`sync-claim:${user.id}`, 10],
      ...(claimInbox
        ? [[`sync-claim-target:${claimInbox}`, 30]] : []),
      ...(claimId ? [[`sync-claim-target-id:${claimId}`, 30]] : []),
      [`sync-claim-ip:${clientIp(req)}`, 30]])))
      return err(429, "terlalu sering");
    if (await claimBlocked(env, claimInbox, user.id) ||
        await claimIdBlocked(env, claimId, user.id)) {
      await audit(env, user.id, "sync_put_conflict", "klaim-pemilik-lain");
      return syncVersionConflict(generation);
    }
  }
  // Fingerprint provenance dinilai tanpa syarat deklarasi:
  // payload curian yang stamp-nya dicopot tetap tertangkap
  // selama pemilik pertama masih menyimpan sesi yang sama.
  const fpHashes = await Promise.all(syncFingerprintValues(parsed)
    .map((v) => sha256Hex(`nodvane-fp-v1:${v}`)));
  if (await fingerprintBlocked(env, fpHashes, user.id)) {
    await audit(env, user.id, "sync_put_conflict", "fingerprint-pemilik-lain");
    return syncVersionConflict(generation);
  }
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
    "AND EXISTS(SELECT 1 FROM sync_blobs WHERE user_id=? AND blob_version=?) " +
    `AND ${SESSION_GUARD_SQL}`)
    .bind(user.id, generation, user.id, nextVersion,
      ...sessionGuardBinds(user));
  // Guard bersama tiap pernyataan tulis blob: sesi hidup +
  // epoch kini (in-flight reset kalah), klaim alias, fingerprint.
  const writeGuardSql =
    ` AND ${SESSION_GUARD_SQL} AND (? IS NULL OR NOT ${CLAIM_BLOCK_SQL})` +
    ` AND (? IS NULL OR NOT ${CLAIM_ID_BLOCK_SQL})` +
    fingerprintBlockSql(fpHashes.length);
  const writeGuardBinds = [...sessionGuardBinds(user),
    claimInbox, claimInbox, user.id,
    claimId, claimId, user.id,
    ...(fpHashes.length ? [...fpHashes, user.id] : [])];
  // Registrasi fingerprint hanya bila blob tulisan INI yang
  // mendarat (ciphertext unik per PUT): kalah race tidak
  // mendaftarkan/menghapus fingerprint siapa pun. PUT kosong /
  // menyusut membersihkan fingerprint sesi yang sudah pergi,
  // pewarisan sesudahnya tidak terblokir basi.
  const fingerprintStmts = () => {
    const landed = "EXISTS(SELECT 1 FROM sync_blobs WHERE user_id=? AND ciphertext=?)";
    const stmts = [fpHashes.length
      ? env.DB.prepare(
          "DELETE FROM sync_fingerprints WHERE user_id=? " +
          `AND fingerprint NOT IN (${fpHashes.map(() => "?").join(",")}) ` +
          `AND ${landed}`)
          .bind(user.id, ...fpHashes, user.id, ciphertext)
      : env.DB.prepare(
          `DELETE FROM sync_fingerprints WHERE user_id=? AND ${landed}`)
          .bind(user.id, user.id, ciphertext)];
    if (fpHashes.length) {
      stmts.push(env.DB.prepare(
        "INSERT OR IGNORE INTO sync_fingerprints(fingerprint,user_id,updated_at) " +
        fpHashes.map(() =>
          `SELECT ?,?,? WHERE ${landed}`).join(" UNION ALL "))
        .bind(...fpHashes.flatMap((h) => [h, user.id, at, user.id, ciphertext])));
    }
    return stmts;
  };
  const finishBatch = async (stmts, blobIndex) => {
    const results = await env.DB.batch(stmts);
    if (changesOf(results?.[blobIndex]) !== 1) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      const now = await ensureSyncState(env, user.id);
      return syncVersionConflict(now?.generation ?? generation);
    }
    await audit(env, user.id, "sync_put",
      `v${nextVersion} ${payloadBytes}B` +
      (counts.empty ? " kosong" : "") +
      ((claimInbox || claimId) ? " klaim" : ""));
    return json({ ok: true, blobVersion: nextVersion, updatedAt: at,
      versionGuard: true });
  };
  // Recovery eksplisit: ganti blob legacy/rusak/beda-link yang
  // macet (termasuk linkId lama hilang) hanya dengan flag
  // recoveryReplace + re-auth segar. Sync otomatis tidak
  // pernah mengirim flag ini, jadi save tidak terganti diam-diam.
  const recoveryReplace = b?.recoveryReplace === true;
  const requireRecoveryAuth = async () => {
    if (!recoveryReplace) return false;
    return requireRecentAuth(env, user, b?.password, googleFromBody(b));
  };

  if (existing) {
    const cls = classifySyncMetadata(existing.metadata);
    const existingLink = cls.kind === "v2" ? cls.linkId : null;
    const tombstoned = existingLink && await env.DB.prepare(
      "SELECT link_id FROM sync_link_history WHERE user_id=? AND link_id=?")
      .bind(user.id, existingLink).first();
    const deadBlob = existing.blob_version < generation ||
      (existing.blob_version === generation && Boolean(tombstoned));
    if (deadBlob) {
      // Sisa restore sesudah DELETE (beda-link termasuk): blob
      // sudah mati, PUT link baru dengan expectedVersion =
      // generasi kini menggantinya atomik — tidak macet
      // permanen menunggu DELETE link lama yang tak dikenal
      // aplikasi. Link lama yang ter-tombstone tetap ditolak.
      if (expected.value !== generation) {
        await audit(env, user.id, "sync_put_conflict", "generasi-tombstone");
        return syncVersionConflict(generation);
      }
      const history = await env.DB.prepare(
        "SELECT link_id FROM sync_link_history WHERE user_id=? AND link_id=?")
        .bind(user.id, b.linkId).first();
      if (history) {
        await audit(env, user.id, "sync_put_conflict", "tombstone-link-lama");
        return json({ error: "sesi sudah dihapus, taut ulang",
          blobVersion: generation, linkId: b.linkId }, 409);
      }
      return finishBatch([
        env.DB.prepare(
          "UPDATE sync_blobs SET ciphertext=?,metadata=?,blob_version=?,updated_at=?,empty=? " +
          "WHERE user_id=? AND blob_version=? " +
          "AND EXISTS(SELECT 1 FROM sync_state WHERE user_id=? AND generation=?) " +
          "AND NOT EXISTS(SELECT 1 FROM sync_link_history WHERE user_id=? AND link_id=?)" +
          writeGuardSql)
          .bind(ciphertext, metadata, nextVersion, at,
            counts.empty ? 1 : 0, user.id, existing.blob_version,
            user.id, generation, user.id, b.linkId, ...writeGuardBinds),
        bumpState, ...fingerprintStmts(),
      ], 0);
    }
    if (existing.blob_version !== generation) {
      // Blob lebih baru dari generasi (state rollback): fail-
      // closed, jangan timpa save yang mungkin lebih segar.
      await audit(env, user.id, "sync_put_conflict", "generasi-tombstone");
      return syncVersionConflict(generation);
    }
    // Cabang recovery blob hidup tapi macet: legacy, beda-link,
    // atau tidak terdekripsi. Tanpa flag+re-auth jawaban lama
    // persis (409/410); dengan keduanya blob diganti dan link
    // lama masuk riwayat tombstone sesudah tulisan mendarat.
    const replaceStuckBlob = async (oldLink) => {
      const stmts = [env.DB.prepare(
        "UPDATE sync_blobs SET ciphertext=?,metadata=?,blob_version=?,updated_at=?,empty=? " +
        "WHERE user_id=? AND blob_version=? " +
        "AND EXISTS(SELECT 1 FROM sync_state WHERE user_id=? AND generation=?) " +
        "AND NOT EXISTS(SELECT 1 FROM sync_link_history WHERE user_id=? AND link_id=?)" +
        writeGuardSql)
        .bind(ciphertext, metadata, nextVersion, at,
          counts.empty ? 1 : 0, user.id, existing.blob_version,
          user.id, generation, user.id, b.linkId, ...writeGuardBinds)];
      if (oldLink && oldLink !== b.linkId) {
        stmts.push(env.DB.prepare(
          "INSERT OR IGNORE INTO sync_link_history(user_id,link_id,deleted_at) " +
          "SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM sync_blobs " +
          "WHERE user_id=? AND ciphertext=?)")
          .bind(user.id, oldLink, at, user.id, ciphertext));
      }
      stmts.push(bumpState, ...fingerprintStmts());
      return finishBatch(stmts, 0);
    };
    if (cls.kind === "legacy") {
      if (expected.value === generation && await requireRecoveryAuth()) {
        let oldLink = null;
        try {
          const meta = JSON.parse(existing.metadata);
          if (validSyncLinkId(meta?.linkId)) oldLink = meta.linkId;
        } catch {}
        return replaceStuckBlob(oldLink);
      }
      await audit(env, user.id, "sync_put_conflict", "legacy");
      let legacyLink = null;
      try {
        const meta = JSON.parse(existing.metadata);
        if (validSyncLinkId(meta?.linkId)) legacyLink = meta.linkId;
      } catch {}
      return json({ error: "sesi lama, taut ulang",
        blobVersion: generation, linkId: legacyLink }, 409);
    }
    if (cls.linkId !== b.linkId) {
      if (expected.value === generation && await requireRecoveryAuth())
        return replaceStuckBlob(cls.linkId);
      await audit(env, user.id, "sync_put_conflict", "link-beda");
      return json({ error: "sesi sudah tertaut",
        blobVersion: generation, linkId: cls.linkId }, 409);
    }
    if (expected.value !== existing.blob_version || expected.value !== generation) {
      await audit(env, user.id, "sync_put_conflict", "versi-berubah");
      return json({ error: "versi sesi berubah", blobVersion: generation }, 409);
    }
    // Guard dekripsi: save lama wajib terbaca dan kekosongannya
    // dinilai dari isi terdekripsi, bukan metadata yang bisa
    // diubah tulis DB terbatas. Tidak terbaca = recovery/410.
    let existingCounts;
    try {
      existingCounts = syncPayloadCounts(
        JSON.parse(await decryptBlob(env, user, existing, cls)));
    } catch {
      if (await requireRecoveryAuth()) return replaceStuckBlob(null);
      await audit(env, user.id, "sync_put_conflict", "tidak-terbaca");
      return json({ error: "sesi tersimpan tidak terbaca, taut ulang",
        blobVersion: generation, linkId: cls.linkId }, 410);
    }
    // Save kosong tidak menimpa save berisi atas kata klien saja
    // (explicitEmpty diabaikan): wajib intent terbitan server
    // yang terikat user+link+versi+hash payload dan sekali pakai.
    const needsIntent = counts.empty && !existingCounts.empty;
    // PUT menyusut (sesi berkurang, belum kosong) adalah
    // destruktif sebagian: token curian saja tidak cukup,
    // wajib auth segar/password/Google. Sync rutin yang
    // menambah/memperbarui sesi tidak menyusut dan tidak
    // diganggu. Sisa jujur: ganti-isi jumlah sama dengan token
    // curian = kompromi akun, diterima model sync otomatis.
    const shrinks = !counts.empty && !existingCounts.empty &&
      counts.accounts + counts.externalAgents <
        existingCounts.accounts + existingCounts.externalAgents;
    if (shrinks &&
        !(await requireRecentAuth(env, user, b?.password, googleFromBody(b)))) {
      await audit(env, user.id, "sync_put_conflict", "menyusut-tanpa-reauth");
      return reauthErr();
    }
    let intentHash = null;
    let payloadHash = null;
    if (needsIntent) {
      if (!intentToken) {
        await audit(env, user.id, "sync_put_conflict", "kosong-menimpa-berisi");
        return err(409, "sesi kosong tidak menimpa sesi berisi");
      }
      intentHash = await sha256Hex(intentToken);
      payloadHash = await sha256Hex(b.payload);
      const intent = await env.DB.prepare(
        "SELECT token_hash FROM sync_empty_intents WHERE token_hash=? AND user_id=? " +
        "AND link_id=? AND expected_version=? AND payload_hash=? " +
        "AND used_at IS NULL AND expires_at>?")
        .bind(intentHash, user.id, b.linkId, expected.value,
          payloadHash, at).first();
      if (!intent) {
        await audit(env, user.id, "sync_put_conflict", "intent-kosong-tidak-sah");
        return err(409, "sesi kosong tidak menimpa sesi berisi");
      }
    }
    const stmts = [];
    // Konsumsi intent dinilai ulang di dalam batch (expiry +
    // ikatan user/link/versi/hash), bukan hanya SELECT sebelum.
    if (needsIntent) stmts.push(env.DB.prepare(
      "UPDATE sync_empty_intents SET used_at=? WHERE token_hash=? AND user_id=? " +
      "AND link_id=? AND expected_version=? AND payload_hash=? " +
      "AND used_at IS NULL AND expires_at>?")
      .bind(at, intentHash, user.id, b.linkId, expected.value,
        payloadHash, at));
    const blobIndex = stmts.length;
    stmts.push(env.DB.prepare(
      "UPDATE sync_blobs SET ciphertext=?,metadata=?,blob_version=?,updated_at=?,empty=? " +
      "WHERE user_id=? AND blob_version=? " +
      "AND json_extract(metadata,'$.v')=2 AND json_extract(metadata,'$.linkId')=? " +
      "AND EXISTS(SELECT 1 FROM sync_state WHERE user_id=? AND generation=?) " +
      "AND NOT EXISTS(SELECT 1 FROM sync_link_history WHERE user_id=? AND link_id=?)" +
      writeGuardSql +
      (needsIntent
        ? " AND EXISTS(SELECT 1 FROM sync_empty_intents WHERE token_hash=? " +
          "AND user_id=? AND link_id=? AND expected_version=? AND payload_hash=? " +
          "AND used_at IS NOT NULL)"
        : ""))
      .bind(ciphertext, metadata, nextVersion, at, counts.empty ? 1 : 0,
        user.id, expected.value, b.linkId,
        user.id, generation, user.id, b.linkId, ...writeGuardBinds,
        ...(needsIntent
          ? [intentHash, user.id, b.linkId, expected.value, payloadHash]
          : [])));
    stmts.push(bumpState, ...fingerprintStmts());
    return finishBatch(stmts, blobIndex);
  }
  if (expected.value !== generation) {
    await audit(env, user.id, "sync_put_conflict", "versi-berubah");
    return json({ error: "versi sesi berubah", blobVersion: generation }, 409);
  }
  const history = await env.DB.prepare(
    "SELECT link_id FROM sync_link_history WHERE user_id=? AND link_id=?")
    .bind(user.id, b.linkId).first();
  if (history) {
    await audit(env, user.id, "sync_put_conflict", "tombstone-link-lama");
    return json({ error: "sesi sudah dihapus, taut ulang",
      blobVersion: generation, linkId: b.linkId }, 409);
  }
  // INSERT kondisional satu pernyataan: generasi, riwayat
  // tombstone, ketiadaan blob, sesi/epoch, klaim alias, dan
  // fingerprint dinilai atomik bersama tulisan.
  return finishBatch([
    env.DB.prepare(
      "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at,empty) " +
      "SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM sync_state WHERE user_id=? AND generation=?) " +
      "AND NOT EXISTS(SELECT 1 FROM sync_blobs WHERE user_id=?) " +
      "AND NOT EXISTS(SELECT 1 FROM sync_link_history WHERE user_id=? AND link_id=?)" +
      writeGuardSql)
      .bind(user.id, ciphertext, metadata, nextVersion, at,
        counts.empty ? 1 : 0,
        user.id, generation, user.id, user.id, b.linkId, ...writeGuardBinds),
    bumpState, ...fingerprintStmts(),
  ], 0);
}

// Blob hidup = versi persis generasi kini dan link tidak ada
// di riwayat tombstone. Blob sisa restore sesudah DELETE
// (versi lama / link terhapus) diperlakukan tidak ada.
async function syncBlobTombstoned(env, userId, blob, generation) {
  if (blob.blob_version !== generation) return true;
  const cls = classifySyncMetadata(blob.metadata);
  if (cls.kind !== "v2") return false;
  const row = await env.DB.prepare(
    "SELECT link_id FROM sync_link_history WHERE user_id=? AND link_id=?")
    .bind(userId, cls.linkId).first();
  return Boolean(row);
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
  if (!(await requireRecentAuth(env, user, b?.password, googleFromBody(b)))) return reauthErr();
  const state = await ensureSyncState(env, user.id);
  const generation = state?.generation ?? 0;
  const blob = await env.DB.prepare(
    "SELECT ciphertext,metadata,blob_version FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  if (!blob || await syncBlobTombstoned(env, user.id, blob, generation)) {
    const deadCls = blob ? classifySyncMetadata(blob.metadata) : null;
    return json({ error: "belum ada sesi tersimpan", exists: false,
      blobVersion: generation,
      linkId: deadCls?.kind === "v2" ? deadCls.linkId : null }, 404);
  }
  const cls = classifySyncMetadata(blob.metadata);
  if (cls.kind === "legacy") {
    let legacyLink = null;
    try {
      const meta = JSON.parse(blob.metadata);
      if (validSyncLinkId(meta?.linkId)) legacyLink = meta.linkId;
    } catch {}
    return json({ error: "sesi lama, taut ulang",
      blobVersion: generation, linkId: legacyLink }, 409);
  }
  if (cls.linkId !== b.linkId || blob.blob_version !== b.expectedVersion)
    return syncVersionConflict(generation);
  let counts;
  try {
    counts = syncPayloadCounts(JSON.parse(await decryptBlob(env, user, blob, cls)));
  } catch {
    return json({ error: "sesi tersimpan tidak terbaca, taut ulang",
      blobVersion: generation, linkId: cls.linkId }, 410);
  }
  if (counts.empty)
    return json({ error: "sesi sudah kosong",
      blobVersion: generation, linkId: cls.linkId }, 409);
  const token = randomToken(32);
  const expiresAt = nowSec() + EMPTY_INTENT_TTL_SEC;
  const inserted = await env.DB.prepare(
    "INSERT INTO sync_empty_intents(token_hash,user_id,link_id,expected_version,payload_hash,expires_at) " +
    `SELECT ?,?,?,?,?,? WHERE ${SESSION_GUARD_SQL}`)
    .bind(await sha256Hex(token), user.id, b.linkId, b.expectedVersion,
      b.payloadHash, expiresAt, ...sessionGuardBinds(user)).run();
  if (changesOf(inserted) !== 1) return err(401, "belum masuk");
  await audit(env, user.id, "sync_empty_intent", `v${b.expectedVersion}`);
  return json({ intentToken: token, expiresAt });
}

async function syncGet(env, user) {
  if (!(await rateLimit(env, `sync-get:${user.id}`, 60))) return err(429, "terlalu sering");
  const state = await ensureSyncState(env, user.id);
  const generation = state?.generation ?? 0;
  const blob = await env.DB.prepare("SELECT * FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  // Generasi + tombstone dinilai di jalur baca juga: blob lama
  // yang muncul lagi sesudah unlink tidak disajikan.
  if (!blob || await syncBlobTombstoned(env, user.id, blob, generation)) {
    const deadCls = blob ? classifySyncMetadata(blob.metadata) : null;
    return json({ error: "belum ada sesi tersimpan", exists: false,
      deletedAt: state?.deleted_at ?? null,
      blobVersion: generation,
      linkId: deadCls?.kind === "v2" ? deadCls.linkId : null }, 404);
  }
  const cls = classifySyncMetadata(blob.metadata);
  if (cls.kind === "legacy") {
    // linkId blob sendiri disertakan bila ada: recovery DELETE/
    // PUT recoveryReplace tidak macet karena UUID lama hilang.
    let legacyLinkId = null;
    try {
      const meta = JSON.parse(blob.metadata);
      if (validSyncLinkId(meta?.linkId)) legacyLinkId = meta.linkId;
    } catch {}
    return json({ error: "sesi lama tidak terbaca, taut ulang",
      blobVersion: generation, linkId: legacyLinkId }, 410);
  }
  if (!parseSyncEncryptionKey(env.SYNC_ENCRYPTION_KEY))
    return err(503, "sync belum tersedia");
  let payload;
  try {
    payload = await decryptBlob(env, user, blob, cls);
  } catch {
    // Secret berganti/rusak atau ciphertext/metadata diubah: sesi
    // tersimpan tidak terbaca, user taut ulang. Bukan 500.
    return json({ error: "sesi tersimpan tidak terbaca, taut ulang",
      blobVersion: generation, linkId: cls.linkId }, 410);
  }
  // Stamp entitlement/owner disegarkan saat GET: refund/
  // aktivasi sesudah PUT terakhir tidak meninggalkan stamp
  // Premium basi di payload yang dikembalikan.
  try {
    const parsed = stripClientEntitlement(JSON.parse(payload));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      parsed.ownerAccountId = user.id;
      parsed.ownerEmailMasked = maskEmail(user.email);
      parsed.premium = premiumStatus(await entitlement(env, user.id));
      payload = JSON.stringify(parsed);
    }
  } catch {}
  return json({ exists: true, payload, linkId: cls.linkId,
    blobVersion: blob.blob_version, updatedAt: blob.updated_at });
}

async function syncDelete(req, env, user) {
  if (!(await rateLimit(env, `sync-delete:${user.id}`, 10)))
    return err(429, "terlalu sering");
  const b = await bodyJson(req).catch(() => null);
  if (!(await requireRecentAuth(env, user, b?.password, googleFromBody(b)))) return reauthErr();
  // CAS wajib: perangkat basi tidak bisa menghapus save terbaru
  // perangkat lain. Blob hidup v2 terbaca wajib {linkId,
  // expectedVersion} persis. Blob mati (tombstone/restore
  // beda-link), legacy, atau rusak/tidak terdekripsi cukup
  // expectedVersion = generasi kini + re-auth: linkId lama
  // yang hilang/beda tidak membuat recovery macet permanen,
  // generasi CAS tetap mengidentifikasi save persisnya.
  const expected = parseExpectedVersion(req, b);
  if (expected.error || expected.value === null)
    return err(400, "expectedVersion wajib");
  const linkId = b?.linkId ?? null;
  if (linkId !== null && !validSyncLinkId(linkId))
    return err(400, "linkId tidak valid");
  const state = await ensureSyncState(env, user.id);
  const generation = state?.generation ?? 0;
  const blob = await env.DB.prepare(
    "SELECT ciphertext,metadata,blob_version FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  const cls = blob ? classifySyncMetadata(blob.metadata) : null;
  const tombstoned = blob
    ? await syncBlobTombstoned(env, user.id, blob, generation) : false;
  let liveReadable = false;
  if (blob && !tombstoned && cls.kind === "v2" &&
      blob.blob_version === generation) {
    try {
      await decryptBlob(env, user, blob, cls);
      liveReadable = true;
    } catch { liveReadable = false; }
  }
  if (expected.value !== generation ||
      (liveReadable && linkId !== cls.linkId)) {
    await audit(env, user.id, "sync_delete_conflict", "cas");
    return json({ error: "versi sesi berubah", blobVersion: generation,
      linkId: cls?.kind === "v2" ? cls.linkId : null }, 409);
  }
  // Blob mati/legacy/rusak: linkId kiriman diabaikan di batch,
  // link blob sendiri yang masuk riwayat tombstone.
  const batchLinkId = liveReadable ? linkId : null;
  const at = nowSec();
  const deleteVersion = blob ? blob.blob_version : expected.value;
  // Satu transaksi bersyarat CAS: link masuk riwayat tombstone,
  // blob hilang, generasi naik (tidak reset) hanya bila generasi
  // masih yang diharapkan dan blob benar-benar hilang.
  const results = await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO sync_link_history(user_id,link_id,deleted_at) " +
      "SELECT user_id,json_extract(metadata,'$.linkId'),? FROM sync_blobs " +
      "WHERE user_id=? AND blob_version=? AND json_extract(metadata,'$.v')=2 " +
      "AND json_extract(metadata,'$.linkId') IS NOT NULL " +
      `AND (? IS NULL OR json_extract(metadata,'$.linkId')=?) AND ${SESSION_GUARD_SQL}`)
      .bind(at, user.id, deleteVersion, batchLinkId, batchLinkId,
        ...sessionGuardBinds(user)),
    env.DB.prepare(
      "DELETE FROM sync_blobs WHERE user_id=? AND blob_version=? AND " +
      "(? IS NULL OR json_extract(metadata,'$.v') IS NOT 2 OR " +
      `json_extract(metadata,'$.linkId')=?) AND ${SESSION_GUARD_SQL}`)
      .bind(user.id, deleteVersion, batchLinkId, batchLinkId,
        ...sessionGuardBinds(user)),
    env.DB.prepare(
      "UPDATE sync_state SET generation=generation+1,deleted_at=? " +
      "WHERE user_id=? AND generation=? AND NOT EXISTS(" +
      `SELECT 1 FROM sync_blobs WHERE user_id=?) AND ${SESSION_GUARD_SQL}`)
      .bind(at, user.id, expected.value, user.id,
        ...sessionGuardBinds(user)),
    env.DB.prepare(
      "DELETE FROM sync_empty_intents WHERE user_id=? AND EXISTS(" +
      "SELECT 1 FROM sync_state WHERE user_id=? AND generation=?)")
      .bind(user.id, user.id, expected.value + 1),
    // Fingerprint provenance ikut bersih sesudah DELETE sah:
    // pewarisan basis ke akun lain tidak terblokir basi.
    env.DB.prepare(
      "DELETE FROM sync_fingerprints WHERE user_id=? AND EXISTS(" +
      "SELECT 1 FROM sync_state WHERE user_id=? AND generation=?)")
      .bind(user.id, user.id, expected.value + 1),
  ]);
  if (changesOf(results?.[2]) !== 1) {
    const now = await ensureSyncState(env, user.id);
    await audit(env, user.id, "sync_delete_conflict", "cas-race");
    return syncVersionConflict(now?.generation ?? generation);
  }
  await audit(env, user.id, "sync_deleted");
  return json({ ok: true, deletedAt: at, blobVersion: expected.value + 1,
    backupNote: "DB hidup terhapus; cadangan D1 kedaluwarsa maks 7 hari (free)" });
}

// Refund/chargeback manual owner (Lynk resmi hanya
// payment.received/expired). Entitlement dihitung ulang dari
// order paid tersisa dengan CAS version: dua refund bersamaan
// tidak bisa menulis entitlement basi yang menghidupkan Premium.
async function adminRevoke(req, env) {
  // Fail-closed + tanpa oracle konfigurasi: ADMIN_TOKEN
  // hilang/lemah entropi (bukan sekadar <32 karakter: pola
  // berulang 32 karakter ditolak adminTokenStrong) menjawab
  // 401 "ditolak" yang sama persis dengan token salah; sebab
  // persis hanya di audit server. Bucket attempt dinilai
  // SEBELUM cek konfigurasi supaya probing konfigurasi ikut
  // terhitung. Token kuat acak membuat bucket fail global
  // tidak perlu (bucket global = tuas DoS mengunci owner).
  const ip = clientIp(req);
  if (!(await rateLimit(env, `admin-attempt:${ip}`, 60)))
    return err(429, "terlalu sering");
  const adminToken = typeof env.ADMIN_TOKEN === "string"
    ? env.ADMIN_TOKEN.trim() : "";
  const givenHash = await sha256Hex(req.headers.get("x-admin-token") ?? "");
  const expectedHash = await sha256Hex(adminToken);
  const tokenOk = adminTokenStrong(adminToken) &&
    timingSafeEqual(givenHash, expectedHash);
  if (!tokenOk) {
    await audit(env, null, "admin_reject",
      adminTokenStrong(adminToken) ? "token-salah" : "token-lemah-atau-hilang")
      .catch(() => {});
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
    const marked = await env.DB.prepare(
      "UPDATE orders SET status='refunded' WHERE id=? AND status IN ('expired','pending')")
      .bind(order.id).run();
    if (changesOf(marked) === 1) {
      await audit(env, order.user_id, "premium_refunded_no_entitlement", order.id);
      return json({ ok: true, alreadyRefunded: false, noEntitlement: true });
    }
    // Kalah race webhook: order kini paid, refund wajib lewat
    // jalur entitlement di bawah, bukan dilaporkan noEntitlement.
    const nowOrder = await env.DB.prepare(
      "SELECT * FROM orders WHERE id=?").bind(order.id).first();
    if (!nowOrder || nowOrder.status !== "paid")
      return json({ ok: true, alreadyRefunded: true, noEntitlement: true });
    order.status = "paid";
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
    // Urutan baca menentukan race refund vs webhook sah:
    // versi entitlement dibaca DULU, daftar order paid sesudah.
    // Webhook yang mendarat sesudah daftar dibaca menaikkan
    // version, jadi CAS di bawah gagal dan loop mengulang
    // dengan order baru ikut terhitung. Urutan lama (order
    // dulu, versi kemudian) membiarkan CAS sukses menulis
    // entitlement basi tanpa pembayaran sah yang baru masuk.
    const current = await entitlement(env, order.user_id);
    const paidOrders = await env.DB.prepare(
      "SELECT plan,paid_at,created_at FROM orders WHERE user_id=? AND status='paid' " +
      "ORDER BY COALESCE(paid_at,created_at) ASC").bind(order.user_id).all();
    next = recomputeEntitlement(paidOrders.results ?? paidOrders);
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
    // Fingerprint tanpa save berisi hidup = basi, bersihkan.
    env.DB.prepare(
      "DELETE FROM sync_fingerprints WHERE NOT EXISTS(" +
      "SELECT 1 FROM sync_blobs sb JOIN users u ON u.id=sb.user_id " +
      "WHERE sb.user_id=sync_fingerprints.user_id " +
      "AND u.deleted_at IS NULL AND COALESCE(sb.empty,0)=0)"),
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

async function handle(req, env, ctx = null) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "OPTIONS") return corsPreflight(req);
      await ensureSchema(env);
      if (path === "/health")
        return json({ ok: true, service: "nodvane-account", deployed: true });
      if (req.method === "GET" && path === "/auth/config")
        return json(authConfig(env));
      if (req.method === "POST" && path === "/auth/register") return await register(req, env, ctx);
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
        // Rate limit per IP SEBELUM PBKDF2, dan token dikonsumsi
        // dulu baru hash: token sampah tidak memaksa CPU hash.
        if (!(await rateLimit(env, `verify-ip:${clientIp(req)}`, 60)))
          return err(429, "terlalu sering");
        const userId = await consumeEmailToken(env, b?.token, "verify");
        if (!userId) return err(400, "token tidak valid");
        const passwordHash = hasPassword ? await hashPassword(b.password) : null;
        await env.DB.batch([
          env.DB.prepare(
            "UPDATE users SET email_verified_at=?,password_hash=?," +
            "auth_epoch=COALESCE(auth_epoch,0)+1 WHERE id=?")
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
        // kena limit atau tidak: bukan oracle enumerasi. Kirim
        // async (ctx) supaya latensi email tidak membocorkan.
        const inbox = email ? normalizeEmailForRateLimit(email) ?? email : null;
        if (email && await rateLimits(env, [
          [`reset:${inbox}:${ip}`, 5], [`reset-ip:${ip}`, 60]])) {
          const user = await env.DB.prepare(
            "SELECT * FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
          if (user) await issueEmailToken(env, user, "reset", ctx);
        }
        return json({ ok: true, emailDelivery: "queued" }, 202);
      }
      if (req.method === "POST" && path === "/auth/reset") {
        const b = await bodyJson(req);
        if (!validNewPassword(b?.password))
          return err(400, "password tidak valid");
        if (!(await rateLimit(env, `reset-consume-ip:${clientIp(req)}`, 60)))
          return err(429, "terlalu sering");
        const userId = await consumeEmailToken(env, b?.token, "reset");
        if (!userId) return err(400, "token tidak valid");
        const passwordHash = await hashPassword(b.password);
        // Reset membuktikan mailbox: email terverifikasi, epoch
        // naik (sesi login konkuren password-lama tidak selamat),
        // semua sesi dicabut, tautan Google dilepas (login Google
        // berikutnya menaut ulang ke email terverifikasi ini).
        // Sesi sync tersimpan tidak disentuh.
        await env.DB.batch([
          env.DB.prepare(
            "UPDATE users SET password_hash=?,email_verified_at=COALESCE(email_verified_at,?)," +
            "auth_epoch=COALESCE(auth_epoch,0)+1 WHERE id=?")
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
        return json(await mePayload(env, user, await entitlement(env, user.id)));
      if (req.method === "POST" && path === "/auth/logout") {
        await env.DB.prepare(
          "UPDATE sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL")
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
          status, reason: finalReason, createdAt: order.created_at, paidAt: order.paid_at ?? null }
          );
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
        if (!(await requireRecentAuth(env, user, b?.password, googleFromBody(b)))) return reauthErr();
        // Tiap pernyataan terikat sesi+epoch: reset yang
        // mendarat di tengah request menghapus akun ini tidak
        // boleh diselesaikan sesi yang sudah dicabut. Sesi
        // dihapus terakhir, hanya bila akun benar terhapus di
        // batch ini (sesi login baru sesudah reset selamat).
        const guardedDelete = (table) => env.DB.prepare(
          `DELETE FROM ${table} WHERE user_id=? AND ${SESSION_GUARD_SQL}`)
          .bind(user.id, ...sessionGuardBinds(user));
        const results = await env.DB.batch([
          guardedDelete("sync_blobs"),
          guardedDelete("sync_state"),
          guardedDelete("sync_link_history"),
          guardedDelete("sync_empty_intents"),
          guardedDelete("sync_fingerprints"),
          guardedDelete("sync_tombstones"),
          guardedDelete("email_tokens"),
          guardedDelete("identities"),
          guardedDelete("entitlements"),
          env.DB.prepare(
            "UPDATE users SET deleted_at=?,password_hash=NULL,email=?," +
            `email_inbox=NULL WHERE id=? AND deleted_at IS NULL AND ${SESSION_GUARD_SQL}`)
            .bind(nowSec(), `deleted-${user.id}@invalid`, user.id,
              ...sessionGuardBinds(user)),
          env.DB.prepare(
            "DELETE FROM sessions WHERE user_id=? AND EXISTS(" +
            "SELECT 1 FROM users WHERE id=? AND deleted_at IS NOT NULL)")
            .bind(user.id, user.id),
        ]);
        if (changesOf(results?.[9]) !== 1) return err(401, "belum masuk");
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
    try { return withCors(req, await handle(req, env, ctx)); }
    catch (e) {
      if (e instanceof HttpError) return withCors(req, err(e.status, e.code));
      return withCors(req, err(500, "kesalahan server"));
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(ensureSchema(env).then(() => retentionCleanup(env)));
  },
};
