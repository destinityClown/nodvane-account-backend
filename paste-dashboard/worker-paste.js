// Nodvane backend Akun & Premium — SINGLE FILE siap paste dashboard Cloudflare Workers.
// Cara: Workers & Pages > Create > Worker > Edit code > hapus isi > paste file ini > Deploy.
// Binding wajib: D1 binding bernama DB (Settings > Bindings).
// Vars (bukan secret): GOOGLE_CLIENT_ID, LYNK_CHECKOUT_URL_MONTHLY, LYNK_CHECKOUT_URL_PERMANENT,
//   LYNK_BLOCK_MONTHLY, LYNK_BLOCK_PERMANENT, MAIL_FROM
// Secrets (Settings > Variables and Secrets, tipe Secret): LYNK_MERCHANT_KEY, RESEND_API_KEY, ADMIN_TOKEN
// API key Lynk TIDAK dibutuhkan. Tanpa secret lengkap endpoint terkait menjawab 501.
// Sumber: src/core.js + src/index.js digabung mekanis, logika tidak diubah.

// Logika murni backend Akun & Premium Nodvane. Tanpa dependensi,
// jalan di Cloudflare Workers dan diuji lokal dengan node --test.

const PLANS = {
  monthly: { id: "monthly", priceIdr: 9000, durationDays: 30 },
  permanent: { id: "permanent", priceIdr: 49000, durationDays: null },
};
const OFFLINE_GRACE_DAYS = 7;
const SYNC_BLOB_MAX_BYTES = 256 * 1024;
// OWASP PBKDF2-HMAC-SHA256. Di Workers Free (CPU 10ms/invocation)
// login beruntun bisa kena limit; lihat THREAT-MODEL.md gerbang deploy.
const PASSWORD_PBKDF2_ITERATIONS = 600000;
const PASSWORD_MIN_LENGTH = 10;
// Passphrase sync dibuka di HP, bukan server. Server hanya menolak
// metadata KDF lemah supaya blob tidak bisa diserang offline murah.
const SYNC_KDF = {
  argon2id: { minMemoryKiB: 65536, minIterations: 3, minParallelism: 1 },
  pbkdf2Sha256: { minIterations: 600000 },
};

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
  const plan = PLANS[planId];
  if (!plan) return null;
  if (planId === "permanent") return { plan: "permanent", premium_until: null };
  const base = row && row.plan === "monthly" && row.premium_until > at && !row.revoked_at
    ? row.premium_until : at;
  return { plan: "monthly", premium_until: base + plan.durationDays * 86400 };
}

// Tanda tangan webhook Lynk resmi (FAQ Open API Lynk.id):
// sha256_hex(str(grandTotal) + str(refId) + str(message_id) + MerchantKey)
async function lynkSignature(grandTotal, refId, messageId, merchantKey) {
  return sha256Hex(`${grandTotal}${refId}${messageId}${merchantKey}`);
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
  let items = data.items ?? md.items ?? root.items ?? [];
  if (typeof items === "string") items = asObject(items);
  if (items && !Array.isArray(items)) items = [items];
  const first = asObject(Array.isArray(items) ? items[0] : null);
  const utm = asObject(first.utm_params ?? first.utmParams ?? data.utm_params);
  return {
    event: normalizeEvent(root.event ?? root.type ?? root.event_type ??
      data.event ?? data.type ?? data.event_type ?? md.event ?? null),
    messageId: root.message_id ?? root.messageId ?? root.event_id ??
      data.message_id ?? data.messageId ?? data.event_id ??
      md.message_id ?? md.messageId ?? null,
    refId: md.refId ?? md.ref_id ?? md.reference_id ?? data.refId ??
      data.ref_id ?? data.reference_id ?? data.order_id ?? data.orderId ??
      data.transaction_id ?? data.invoice_id ??
      root.refId ?? root.ref_id ?? root.order_id ?? null,
    grandTotal: data.grandTotal ?? data.grand_total ?? md.grandTotal ??
      md.grand_total ?? root.grandTotal ?? root.grand_total ??
      data.total ?? md.total ?? null,
    blockId: first.block_id ?? first.blockId ?? first.uuid ?? null,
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

function validateSyncMetadata(meta) {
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

// ===== src/index.js =====
// Worker backend Akun & Premium Nodvane.
// BELUM TERDEPLOY. Tanpa secret lengkap endpoint terkait menjawab
// 501, bukan berpura-pura jalan. API key Lynk tidak dipakai jalur
// ini (checkout link + UTM + webhook Merchant Key) dan tidak boleh
// masuk aplikasi/repo.

const SESSION_DAYS = 90;
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
const err = (status, code) => json({ error: code }, status);

async function bodyJson(req) {
  try { return await req.json(); } catch { return null; }
}
async function rateLimit(env, bucket, limit, windowSec = 3600) {
  const w = Math.floor(nowSec() / windowSec) * windowSec;
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits(bucket,window_start,count) VALUES(?,?,1) " +
    "ON CONFLICT(bucket,window_start) DO UPDATE SET count=count+1 RETURNING count"
  ).bind(bucket, w).first();
  return row.count <= limit;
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
  return { emailMasked: maskEmail(user.email), emailVerified: !!user.email_verified_at,
    ...premiumStatus(ent) };
}

// Email transaksional: adapter Resend hanya bila secret owner terisi.
// Tanpa itu token tidak bocor ke respons (kecuali ALLOW_DEV_TOKENS=1
// di lingkungan uji lokal, jangan pernah di produksi).
async function sendEmailToken(env, email, purpose, token) {
  if (env.ALLOW_DEV_TOKENS === "1") return { devToken: token };
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) return null;
  const subject = purpose === "verify" ? "Verifikasi email Nodvane" : "Reset password Nodvane";
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({ from: env.MAIL_FROM, to: [email], subject,
      text: `Kode Nodvane: ${token}\nBerlaku 1 jam. Abaikan bila bukan kamu.` }),
  });
  return res.ok ? {} : null;
}
async function issueEmailToken(env, user, purpose) {
  const token = randomToken(24);
  await env.DB.prepare(
    "INSERT INTO email_tokens(token_hash,user_id,purpose,expires_at) VALUES(?,?,?,?)"
  ).bind(await sha256Hex(token), user.id, purpose, nowSec() + 3600).run();
  return sendEmailToken(env, user.email, purpose, token);
}

async function register(req, env) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || typeof b?.password !== "string" || b.password.length < PASSWORD_MIN_LENGTH)
    return err(400, "email/password tidak valid");
  if (!(await rateLimit(env, `register:${email}`, 5))) return err(429, "terlalu sering");
  const existing = await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
  // Jawaban sama untuk email terdaftar: jangan jadi oracle akun.
  if (existing) return json({ ok: true, emailDelivery: "queued" }, 202);
  const user = { id: randomId(), email };
  await env.DB.prepare(
    "INSERT INTO users(id,email,password_hash,created_at) VALUES(?,?,?,?)"
  ).bind(user.id, email, await hashPassword(b.password), nowSec()).run();
  const sent = await issueEmailToken(env, user, "verify");
  await audit(env, user.id, "register");
  return json({ ok: true, emailDelivery: sent ? "queued" : "not_configured",
    ...(sent?.devToken ? { devToken: sent.devToken } : {}) }, 202);
}

async function consumeEmailToken(env, token, purpose) {
  if (typeof token !== "string" || token.length < 16) return null;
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
  if (!email || typeof b?.password !== "string") return err(400, "tidak valid");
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
  const parts = String(b?.idToken ?? "").split(".");
  if (parts.length !== 3) return err(400, "token tidak valid");
  const dec = (s) => JSON.parse(new TextDecoder().decode(base64UrlDecode(s)));
  let header, payload;
  try { header = dec(parts[0]); payload = dec(parts[1]); } catch { return err(400, "token tidak valid"); }
  if (header.alg !== "RS256" || payload.aud !== env.GOOGLE_CLIENT_ID ||
      !["accounts.google.com", "https://accounts.google.com"].includes(payload.iss) ||
      payload.exp <= nowSec() || payload.email_verified !== true) return err(401, "token ditolak");
  if (Date.now() - jwksCache.at > 3600e3) {
    const r = await fetch("https://www.googleapis.com/oauth2/v3/certs");
    if (!r.ok) return err(502, "jwks google gagal");
    jwksCache = { at: Date.now(), keys: (await r.json()).keys ?? [] };
  }
  const jwk = jwksCache.keys.find((k) => k.kid === header.kid);
  if (!jwk) return err(401, "kunci google tidak dikenal");
  const key = await crypto.subtle.importKey("jwk", jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key,
    base64UrlDecode(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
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
  const plan = PLANS[b?.plan];
  if (!plan) return err(400, "plan tidak dikenal");
  if (!user.email_verified_at) return err(403, "email belum diverifikasi");
  const base = plan.id === "monthly" ? env.LYNK_CHECKOUT_URL_MONTHLY : env.LYNK_CHECKOUT_URL_PERMANENT;
  if (!base || !env.LYNK_MERCHANT_KEY) return err(501, "pembayaran belum dikonfigurasi");
  if (!(await rateLimit(env, `checkout:${user.id}`, 20))) return err(429, "terlalu sering");
  const orderId = randomToken(18);
  await env.DB.prepare(
    "INSERT INTO orders(id,user_id,plan,price_idr,created_at) VALUES(?,?,?,?,?)"
  ).bind(orderId, user.id, plan.id, plan.priceIdr, nowSec()).run();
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
  const text = await req.text().catch(() => "");
  const meta = { bodyChars: text.length, parse: "empty" };
  if (!text.trim()) return { body: {}, meta };
  try {
    const v = JSON.parse(text);
    meta.parse = v && typeof v === "object" ? "json" : "json-nonobject";
    return { body: v && typeof v === "object" ? v : {}, meta };
  } catch {
    meta.parse = "form";
    return { body: Object.fromEntries(new URLSearchParams(text)), meta };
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
  const { body, meta } = await webhookBody(req);
  const p = parseLynkWebhook(body);
  const given = (req.headers.get("x-lynk-signature") ?? "").trim();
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
    },
    signaturePresent: !!given, signatureLength: given.length,
    merchantConfigured: !!env.LYNK_MERCHANT_KEY,
    shape: payloadShape(body).slice(0, 1200),
  };
  const reply = async (outcome, response) => {
    await logWebhookDiag(env, { outcome, status: response.status, ...diag });
    return response;
  };
  const isPayment = typeof p.event === "string" && p.event.startsWith("payment.");
  const hasPaymentFields = p.messageId != null || p.refId != null || p.grandTotal != null;
  if (LYNK_TEST_EVENTS.has(p.event) || (!isPayment && !hasPaymentFields && !given))
    return reply("test", json({ ok: true, test: true }));
  if (!env.LYNK_MERCHANT_KEY)
    return reply("not_configured", err(501, "webhook belum dikonfigurasi"));
  if (!p.messageId || !p.refId || p.grandTotal == null)
    return reply("missing_fields",
      json({ error: "field webhook kurang", diag: { event: diag.event, fields: diag.fields, shape: diag.shape } }, 400));
  const expected = await lynkSignature(p.grandTotal, p.refId, p.messageId, env.LYNK_MERCHANT_KEY);
  if (!timingSafeEqual(expected, given.toLowerCase()))
    return reply("bad_signature", err(401, "tanda tangan tidak valid"));
  if (p.event !== "payment.received" && p.event !== "payment.expired")
    return reply("ignored", json({ ok: true, ignored: p.event }));
  const seen = await env.DB.prepare("SELECT message_id FROM payment_events WHERE message_id=?")
    .bind(String(p.messageId)).first();
  if (seen) return reply("duplicate", json({ ok: true, duplicate: true }));
  const order = p.orderToken
    ? await env.DB.prepare("SELECT * FROM orders WHERE id=?").bind(p.orderToken).first() : null;
  const record = (result) => env.DB.prepare(
    "INSERT OR IGNORE INTO payment_events(message_id,order_id,event,result,received_at) VALUES(?,?,?,?,?)"
  ).bind(String(p.messageId), order?.id ?? null, p.event, result, nowSec()).run();
  if (!order) { await record("rejected"); return reply("rejected_order", err(422, "order tidak dikenal")); }
  if (p.event === "payment.expired") {
    await env.DB.prepare("UPDATE orders SET status='expired' WHERE id=? AND status='pending'")
      .bind(order.id).run();
    await record("applied");
    return reply("expired_applied", json({ ok: true }));
  }
  // Jumlah: grandTotal bisa memuat fee di atas harga produk; di bawah
  // harga snapshot wajib ditolak. Produk dicocokkan bila block id
  // dikonfigurasi owner. Wajib dibuktikan webhook uji nyata.
  const plan = PLANS[order.plan];
  const expectedBlock = order.plan === "monthly" ? env.LYNK_BLOCK_MONTHLY : env.LYNK_BLOCK_PERMANENT;
  if (Number(p.grandTotal) < plan.priceIdr ||
      (expectedBlock && p.blockId && p.blockId !== expectedBlock)) {
    await record("rejected");
    return reply("rejected_amount", err(422, "jumlah/produk tidak cocok"));
  }
  if (order.status === "paid") { await record("duplicate"); return reply("duplicate", json({ ok: true, duplicate: true })); }
  if (order.status === "refunded") { await record("rejected"); return reply("rejected_refunded", err(422, "order sudah refund")); }
  const next = applyPlan(await entitlement(env, order.user_id), order.plan);
  await env.DB.batch([
    env.DB.prepare("UPDATE orders SET status='paid',lynk_ref_id=?,paid_at=? WHERE id=?")
      .bind(String(p.refId), nowSec(), order.id),
    env.DB.prepare(
      "INSERT INTO entitlements(user_id,plan,premium_until,revoked_at,revoke_reason,updated_at) " +
      "VALUES(?,?,?,NULL,NULL,?) ON CONFLICT(user_id) DO UPDATE SET plan=excluded.plan," +
      "premium_until=excluded.premium_until,revoked_at=NULL,revoke_reason=NULL,updated_at=excluded.updated_at"
    ).bind(order.user_id, next.plan, next.premium_until, nowSec()),
    env.DB.prepare(
      "INSERT OR IGNORE INTO payment_events(message_id,order_id,event,result,received_at) VALUES(?,?,?,?,?)"
    ).bind(String(p.messageId), order.id, p.event, "applied", nowSec()),
  ]);
  await audit(env, order.user_id, "premium_activated", order.plan);
  return reply("applied", json({ ok: true }));
}

async function syncPut(req, env, user) {
  const b = await bodyJson(req);
  const metaErr = validateSyncMetadata(b?.metadata);
  if (metaErr) return err(400, metaErr);
  if (typeof b?.ciphertext !== "string") return err(400, "ciphertext wajib");
  let bytes;
  try { bytes = base64UrlDecode(b.ciphertext); } catch { return err(400, "ciphertext tidak valid"); }
  if (bytes.length === 0 || bytes.length > SYNC_BLOB_MAX_BYTES) return err(413, "blob terlalu besar");
  if (!(await rateLimit(env, `sync-put:${user.id}`, 60))) return err(429, "terlalu sering");
  const cur = await env.DB.prepare("SELECT blob_version FROM sync_blobs WHERE user_id=?")
    .bind(user.id).first();
  const version = (cur?.blob_version ?? 0) + 1;
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO sync_blobs(user_id,ciphertext,metadata,blob_version,updated_at) VALUES(?,?,?,?,?) " +
      "ON CONFLICT(user_id) DO UPDATE SET ciphertext=excluded.ciphertext,metadata=excluded.metadata," +
      "blob_version=excluded.blob_version,updated_at=excluded.updated_at"
    ).bind(user.id, b.ciphertext, JSON.stringify(b.metadata), version, nowSec()),
    env.DB.prepare("DELETE FROM sync_tombstones WHERE user_id=?").bind(user.id),
  ]);
  await audit(env, user.id, "sync_put", `v${version} ${bytes.length}B`);
  return json({ ok: true, blobVersion: version, updatedAt: nowSec() });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (path === "/health") return json({ ok: true, service: "nodvane-account", deployed: true });
      if (req.method === "POST" && path === "/auth/register") return register(req, env);
      if (req.method === "POST" && path === "/auth/login") return login(req, env);
      if (req.method === "POST" && path === "/auth/google") return googleLogin(req, env);
      if (path === "/webhooks/lynk" && (req.method === "POST" || req.method === "GET"))
        return req.method === "GET" ? json({ ok: true, test: true }) : lynkWebhook(req, env);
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
        let sent = null;
        if (user && await rateLimit(env, `reset:${email}`, 5)) sent = await issueEmailToken(env, user, "reset");
        return json({ ok: true, ...(sent?.devToken ? { devToken: sent.devToken } : {}) }, 202);
      }
      if (req.method === "POST" && path === "/auth/reset") {
        const b = await bodyJson(req);
        if (typeof b?.password !== "string" || b.password.length < PASSWORD_MIN_LENGTH)
          return err(400, "password tidak valid");
        const userId = await consumeEmailToken(env, b?.token, "reset");
        if (!userId) return err(400, "token tidak valid");
        // Reset password login TIDAK memulihkan passphrase sync.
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
        if (!env.ADMIN_TOKEN || !timingSafeEqual(
          req.headers.get("x-admin-token") ?? "", env.ADMIN_TOKEN)) return err(401, "ditolak");
        const b = await bodyJson(req);
        const order = await env.DB.prepare("SELECT * FROM orders WHERE id=?").bind(b?.orderId ?? "").first();
        if (!order) return err(404, "order tidak dikenal");
        await env.DB.batch([
          env.DB.prepare("UPDATE orders SET status='refunded' WHERE id=?").bind(order.id),
          env.DB.prepare("UPDATE entitlements SET revoked_at=?,revoke_reason=? WHERE user_id=?")
            .bind(nowSec(), String(b?.reason ?? "refund").slice(0, 100), order.user_id),
        ]);
        await audit(env, order.user_id, "premium_revoked", order.id);
        return json({ ok: true });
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
      if (req.method === "POST" && path === "/premium/checkout") return checkout(req, env, user);
      if (req.method === "GET" && path === "/premium/status")
        return json(premiumStatus(await entitlement(env, user.id)));
      if (req.method === "PUT" && path === "/sync/session") return syncPut(req, env, user);
      if (req.method === "GET" && path === "/sync/session") {
        if (!(await rateLimit(env, `sync-get:${user.id}`, 60))) return err(429, "terlalu sering");
        const blob = await env.DB.prepare("SELECT * FROM sync_blobs WHERE user_id=?").bind(user.id).first();
        if (!blob) {
          const tomb = await env.DB.prepare("SELECT deleted_at FROM sync_tombstones WHERE user_id=?")
            .bind(user.id).first();
          return json({ exists: false, deletedAt: tomb?.deleted_at ?? null }, 404);
        }
        return json({ exists: true, ciphertext: blob.ciphertext,
          metadata: JSON.parse(blob.metadata), blobVersion: blob.blob_version,
          updatedAt: blob.updated_at });
      }
      if (req.method === "DELETE" && path === "/sync/session") {
        await env.DB.batch([
          env.DB.prepare("DELETE FROM sync_blobs WHERE user_id=?").bind(user.id),
          env.DB.prepare(
            "INSERT INTO sync_tombstones(user_id,deleted_at) VALUES(?,?) " +
            "ON CONFLICT(user_id) DO UPDATE SET deleted_at=excluded.deleted_at"
          ).bind(user.id, nowSec()),
        ]);
        await audit(env, user.id, "sync_deleted");
        return json({ ok: true, deletedAt: nowSec(),
          backupNote: "DB hidup terhapus; cadangan D1 kedaluwarsa maks 7 hari (free)" });
      }
      if (req.method === "DELETE" && path === "/account") {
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
      return err(500, "kesalahan server");
    }
  },
};
