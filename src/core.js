// Logika murni backend Akun & Premium Nodvane. Tanpa dependensi,
// jalan di Cloudflare Workers dan diuji lokal dengan node --test.

export const PLANS = {
  monthly: { id: "monthly", priceIdr: 9000, durationDays: 30 },
  permanent: { id: "permanent", priceIdr: 49000, durationDays: null },
};
const OFFLINE_GRACE_DAYS = 7;
// Sync sesi otomatis v2 (keputusan Limes 1 Jan 2027): tanpa tombol,
// tanpa passphrase. Payload JSON sesi maks ~384 KiB; server
// mengenkripsi AES-256-GCM dengan secret SYNC_ENCRYPTION_KEY.
// BUKAN end-to-end: operator pemegang secret + DB teknis bisa
// membuka isi sesi. Lihat THREAT-MODEL.md.
export const SYNC_PAYLOAD_MAX_BYTES = 384 * 1024;
// PBKDF2-HMAC-SHA256 100.000: cap runtime Cloudflare Workers
// WebCrypto (di atas 100k deriveBits melempar NotSupportedError,
// terbukti register live 500 pada 600k, 1 Jan 2027). Di bawah
// rekomendasi OWASP 600k; kompensasi rate-limit login/register
// yang ada. Keputusan Limes 1 Jan 2027: coba 100.000.
export const PASSWORD_PBKDF2_ITERATIONS = 100000;
export const PASSWORD_MIN_LENGTH = 10;
export const PASSWORD_MAX_LENGTH = 256;


const enc = new TextEncoder();
export const nowSec = () => Math.floor(Date.now() / 1000);
export const randomId = () => crypto.randomUUID();
export function randomToken(bytes = 32) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return base64UrlEncode(b);
}
function base64UrlEncode(bytes) {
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
// Bentuk email hanya untuk bucket rate-limit kirim: alias plus
// (semua domain) dan titik Gmail menunjuk inbox yang sama, jadi
// membombardir alias tidak boleh mengalahkan batas per inbox.
// Identitas akun tetap email persis (normalizeEmail), bukan ini.
export function normalizeEmailForRateLimit(email) {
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


// Tanda tangan webhook Lynk v2 (resmi, api.lynk.id/docs):
// lowercase hex HMAC-SHA256(key=MerchantKey,
//   message=X-Lynk-Timestamp + "\n" + raw_body_persis).
// Timestamp unix detik, toleransi 5 menit anti-replay.
const LYNK_TIMESTAMP_TOLERANCE_SEC = 300;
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
export function validSyncLinkId(v) {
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
export function meaningfulDeep(v, depth = 0) {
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
export function validateSyncPayload(payload, ownerAccountId = null, ownerEmailMasked = null) {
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
export function syncPayloadCounts(parsed) {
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
export function parseSyncEncryptionKey(value) {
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
export function syncAad(userId, linkId, blobVersion, metaExtra = "") {
  return metaExtra
    ? `nodvane-sync-v3\n${userId}\n${linkId}\n${blobVersion}\n${metaExtra}`
    : `nodvane-sync-v2\n${userId}\n${linkId}\n${blobVersion}`;
}
export function syncMetaExtra(counts, ownerAccountId) {
  return `${counts.accounts},${counts.externalAgents},` +
    `${counts.hasProfile ? 1 : 0},${counts.empty ? 1 : 0},${ownerAccountId}`;
}
export async function encryptSyncPayload(keyBytes, userId, payload, aad = null) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await syncCryptoKey(keyBytes, "encrypt");
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce,
      additionalData: enc.encode(aad ?? String(userId)) },
    key, enc.encode(payload));
  return { ciphertext: base64UrlEncode(new Uint8Array(ct)),
    nonce: base64UrlEncode(nonce) };
}
export async function decryptSyncPayload(keyBytes, userId, ciphertext, nonce, aad = null) {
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
export function classifySyncMetadata(metadataText) {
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
export const DUMMY_PASSWORD_HASH =
  "pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

// Checkout hanya host Lynk resmi https tanpa kredensial/port
// aneh: konfigurasi server yang salah/terkompromi tidak boleh
// mengarahkan pengguna ke phishing.
export function isAllowedCheckoutUrl(value) {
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
export function validateGoogleClaims(header, payload, clientId, at = nowSec(), nonce = null) {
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
export function syncFingerprintValues(parsed) {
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
export function stripClientEntitlement(parsed) {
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
export function adminTokenStrong(token) {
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
export function normalizeIpForRateLimit(ip) {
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
