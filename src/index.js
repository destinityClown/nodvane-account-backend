// Worker backend Akun & Premium Nodvane.
// BELUM TERDEPLOY. Tanpa secret lengkap endpoint terkait menjawab
// 501, bukan berpura-pura jalan. API key Lynk tidak dipakai jalur
// ini (checkout link + UTM + webhook Merchant Key) dan tidak boleh
// masuk aplikasi/repo.
import {
  PLANS, SYNC_BLOB_MAX_BYTES, PASSWORD_MIN_LENGTH, nowSec, randomId,
  randomToken, sha256Hex, timingSafeEqual, maskEmail, normalizeEmail,
  hashPassword, verifyPassword, premiumStatus, applyPlan,
  lynkSignature, verifyLynkSignatureV2, parseLynkWebhook, payloadShape, safeEventName,
  validateSyncMetadata, base64UrlDecode,
} from "./core.js";

const SESSION_DAYS = 90;
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
const err = (status, code) => json({ error: code }, status);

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
    "access-control-allow-headers": "authorization, content-type",
    "access-control-max-age": "86400",
    "vary": "Origin, Access-Control-Request-Headers",
  } });
}
function authConfig(env) {
  return {
    google: Boolean(env.GOOGLE_CLIENT_ID),
    email: Boolean(env.RESEND_API_KEY && env.MAIL_FROM),
    checkout: Boolean(env.LYNK_MERCHANT_KEY && env.LYNK_CHECKOUT_URL_MONTHLY &&
      env.LYNK_CHECKOUT_URL_PERMANENT && env.LYNK_BLOCK_MONTHLY && env.LYNK_BLOCK_PERMANENT),
  };
}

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

async function register(req, env) {
  const b = await bodyJson(req);
  const email = normalizeEmail(b?.email);
  if (!email || typeof b?.password !== "string" || b.password.length < PASSWORD_MIN_LENGTH)
    return err(400, "email/password tidak valid");
  if (!(await rateLimit(env, `register:${email}`, 5))) return err(429, "terlalu sering");
  // Jangan membuat akun yang tidak akan pernah bisa diverifikasi.
  if (!authConfig(env).email && env.ALLOW_DEV_TOKENS !== "1")
    return err(501, "email belum dikonfigurasi");
  const existing = await env.DB.prepare(
    "SELECT id,email,email_verified_at FROM users WHERE email=? AND deleted_at IS NULL").bind(email).first();
  if (existing && !existing.email_verified_at) {
    // Pendaftaran ulang akun belum terverifikasi = password terbaru
    // yang berlaku + kode baru. Tanpa ini pengguna mengunci dirinya
    // sendiri: verifikasi sukses, login password baru ditolak.
    await env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?")
      .bind(await hashPassword(b.password), existing.id).run();
    const sent = await issueEmailToken(env, existing, "verify");
    return json({ ok: true, emailDelivery: sent ? "queued" : "not_configured",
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
  if (!authConfig(env).checkout || !base) return err(501, "pembayaran belum dikonfigurasi");
  const currentEnt = await entitlement(env, user.id);
  if (plan.id === "monthly" && currentEnt?.plan === "permanent" && !currentEnt.revoked_at)
    return err(409, "Premium permanen sudah aktif");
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
  if (Number(p.customerPay ?? p.grandTotal) < order.price_idr ||
      (expectedBlock && p.blockId && p.blockId !== expectedBlock)) {
    await record("rejected");
    return reply("rejected_amount", err(422, "jumlah/produk tidak cocok"));
  }
  if (order.status === "paid") { await record("duplicate"); return reply("duplicate", json({ ok: true, duplicate: true })); }
  if (order.status === "refunded") { await record("rejected"); return reply("rejected_refunded", err(422, "order sudah refund")); }
  if (order.status === "pending" && nowSec() - order.created_at > 7 * 86400) {
    await env.DB.prepare("UPDATE orders SET status='expired' WHERE id=?").bind(order.id).run();
    await record("rejected"); return reply("rejected_expired", err(422, "order kedaluwarsa"));
  }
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

async function handle(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "OPTIONS") return corsPreflight(req);
      if (path === "/health") return json({ ok: true, service: "nodvane-account", deployed: true });
      if (req.method === "GET" && path === "/auth/config") return json(authConfig(env));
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
        if (!authConfig(env).email && env.ALLOW_DEV_TOKENS !== "1")
          return err(501, "email belum dikonfigurasi");
        let sent = null;
        if (user && await rateLimit(env, `reset:${email}`, 5)) sent = await issueEmailToken(env, user, "reset");
        return json({ ok: true, emailDelivery: "queued",
          ...(sent?.devToken ? { devToken: sent.devToken } : {}) }, 202);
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
}

export default {
  async fetch(req, env) {
    return withCors(req, await handle(req, env));
  },
};
