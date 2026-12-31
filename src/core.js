// Logika murni backend Akun & Premium Nodvane. Tanpa dependensi,
// jalan di Cloudflare Workers dan diuji lokal dengan node --test.

export const PLANS = {
  monthly: { id: "monthly", priceIdr: 9000, durationDays: 30 },
  permanent: { id: "permanent", priceIdr: 49000, durationDays: null },
};
export const OFFLINE_GRACE_DAYS = 7;
export const SYNC_BLOB_MAX_BYTES = 256 * 1024;
// OWASP PBKDF2-HMAC-SHA256. Di Workers Free (CPU 10ms/invocation)
// login beruntun bisa kena limit; lihat THREAT-MODEL.md gerbang deploy.
export const PASSWORD_PBKDF2_ITERATIONS = 600000;
export const PASSWORD_MIN_LENGTH = 10;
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
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) return false;
  const salt = base64UrlDecode(parts[2]);
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return timingSafeEqual(base64UrlEncode(new Uint8Array(bits)), parts[3]);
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
  const plan = PLANS[planId];
  if (!plan) return null;
  if (planId === "permanent") return { plan: "permanent", premium_until: null };
  const base = row && row.plan === "monthly" && row.premium_until > at && !row.revoked_at
    ? row.premium_until : at;
  return { plan: "monthly", premium_until: base + plan.durationDays * 86400 };
}

// Tanda tangan webhook Lynk resmi (FAQ Open API Lynk.id):
// sha256_hex(str(grandTotal) + str(refId) + str(message_id) + MerchantKey)
export async function lynkSignature(grandTotal, refId, messageId, merchantKey) {
  return sha256Hex(`${grandTotal}${refId}${messageId}${merchantKey}`);
}

// Ekstraksi payload webhook. Bentuk persis wajib dicocokkan dengan
// webhook uji nyata sebelum deploy (gerbang di DEPLOY-CHECKLIST.md);
// parser ini menerima varian field yang didokumentasikan FAQ.
export function parseLynkWebhook(body) {
  const data = body?.data ?? body ?? {};
  const md = data.message_data ?? data.messageData ?? {};
  const items = data.items ?? md.items ?? body?.items ?? [];
  const first = Array.isArray(items) ? items[0] ?? {} : {};
  let utm = first.utm_params ?? first.utmParams ?? data.utm_params ?? {};
  if (typeof utm === "string") {
    try { utm = JSON.parse(utm); }
    catch { utm = Object.fromEntries(new URLSearchParams(utm)); }
  }
  return {
    event: body?.event ?? body?.type ?? data.event ?? data.type ?? md.event ?? null,
    messageId: body?.message_id ?? body?.messageId ?? data.message_id ??
      data.messageId ?? md.message_id ?? md.messageId ?? null,
    refId: md.refId ?? md.ref_id ?? data.refId ?? data.ref_id ??
      data.order_id ?? body?.refId ?? body?.ref_id ?? null,
    grandTotal: data.grandTotal ?? data.grand_total ?? md.grandTotal ??
      md.grand_total ?? body?.grandTotal ?? body?.grand_total ?? null,
    blockId: first.block_id ?? first.blockId ?? first.uuid ?? null,
    orderToken: utm?.utm_content ?? utm?.content ?? null,
  };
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
