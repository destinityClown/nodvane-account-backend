-- Nodvane D1 schema — paste di Cloudflare dashboard: D1 > database nodvane-account > Console > paste > Execute.
-- Jalankan SEKALI pada database kosong. Binding Worker harus bernama DB.
-- DIHASILKAN MEKANIS dari schema.sql oleh scripts/build-paste.mjs. JANGAN edit manual.

-- D1 backend Akun & Premium Nodvane. Terdeploy: Worker + D1
-- nodvane-account live; /auth/config live google/email/checkout/
-- sync true (terverifikasi 1-2 Jan 2027).
-- 0.8.55: generasi sync monotonik + riwayat tombstone, intent
-- pengosongan, replay Google sekali pakai, kolom auth/idle sesi,
-- versi CAS entitlement, indeks retensi.
-- 0.8.56: users/sessions.auth_epoch, orders.fulfil_token,
-- sync_blobs.empty.
-- 0.8.57: users.email_inbox (klaim alias), sync_fingerprints
-- (provenance identitas sesi). Worker juga membuat
-- skema aditif ini sendiri secara idempoten (ensureSchema);
-- migrations/0001-0855.sql untuk penerapan manual owner.
-- Prinsip: server tidak menyimpan sesi Muse polos, password
-- polos, token sesi polos, atau API key Lynk. Sesi sync v2
-- tersimpan sebagai ciphertext AES-256-GCM server-side (secret
-- SYNC_ENCRYPTION_KEY di Worker, bukan di DB/repo): BUKAN
-- end-to-end, operator pemegang secret + DB bisa membukanya.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  email_verified_at INTEGER,
  password_hash TEXT,              -- null bila hanya Google
  created_at INTEGER NOT NULL,
  deleted_at INTEGER,
  auth_epoch INTEGER NOT NULL DEFAULT 0, -- naik tiap reset/verify
  email_inbox TEXT               -- inbox ternormalisasi alias Gmail/plus
);

CREATE TABLE IF NOT EXISTS identities (
  provider TEXT NOT NULL,          -- 'google'
  subject TEXT NOT NULL,           -- sub Google, bukan email
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (provider, subject)
);
CREATE INDEX IF NOT EXISTS idx_identities_user ON identities(user_id);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,     -- SHA-256 token acak perangkat
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,     -- absolut 30 hari
  revoked_at INTEGER,
  auth_at INTEGER,                 -- login/re-auth terakhir (aksi destruktif)
  last_seen_at INTEGER,            -- idle timeout 14 hari
  auth_epoch INTEGER NOT NULL DEFAULT 0 -- wajib = users.auth_epoch
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS email_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  purpose TEXT NOT NULL,           -- 'verify' | 'reset'
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER               -- cooldown terbit ulang anti-bombardir
);
CREATE INDEX IF NOT EXISTS idx_email_tokens_user ON email_tokens(user_id,purpose);
CREATE INDEX IF NOT EXISTS idx_email_tokens_expires ON email_tokens(expires_at);

CREATE TABLE IF NOT EXISTS entitlements (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  plan TEXT NOT NULL,              -- 'monthly' | 'permanent'
  premium_until INTEGER,           -- null = permanen
  revoked_at INTEGER,
  revoke_reason TEXT,
  updated_at INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 0  -- CAS refund bersamaan
);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,             -- token buram di utm_content Lynk
  user_id TEXT NOT NULL REFERENCES users(id),
  plan TEXT NOT NULL,
  price_idr INTEGER NOT NULL,      -- snapshot harga keputusan owner
  status TEXT NOT NULL DEFAULT 'pending', -- pending|paid|expired|refunded
  lynk_ref_id TEXT UNIQUE,
  created_at INTEGER NOT NULL,
  paid_at INTEGER,
  fulfil_token TEXT                -- token transisi webhook pemenang
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status,created_at);
-- Satu pending per user+plan: race checkout tidak membuat dua link payable.
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_one_pending ON orders(user_id, plan) WHERE status='pending';

-- Dedup webhook: message_id Lynk unik. Replay tidak mengaktifkan dua kali.
CREATE TABLE IF NOT EXISTS payment_events (
  message_id TEXT PRIMARY KEY,
  order_id TEXT,
  event TEXT NOT NULL,
  result TEXT NOT NULL,            -- applied|duplicate|rejected
  received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_events_order ON payment_events(order_id,received_at);

-- Blob sync sesi Muse v2: ciphertext AES-256-GCM server-side.
-- Metadata {v:2,cipher,linkId,nonce,aad:3,accounts,externalAgents,
-- profile,empty} terikat AAD; tanpa passphrase. Baris legacy v1
-- (metadata kdf/passphrase) tidak dibaca/ditimpa: GET 410,
-- PUT 409, sampai DELETE eksplisit lalu taut ulang.
CREATE TABLE IF NOT EXISTS sync_blobs (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  ciphertext TEXT NOT NULL,        -- base64url AES-256-GCM, payload maks ~384 KiB
  metadata TEXT NOT NULL,          -- JSON {v:2,cipher,linkId,nonce}
  blob_version INTEGER NOT NULL,   -- monoton naik, anti rollback diam-diam
  updated_at INTEGER NOT NULL,
  empty INTEGER NOT NULL DEFAULT 0 -- save kosong: tidak blokir klaim
);

-- Bukti hapus lama (satu slot): hanya sumber backfill migrasi
-- 0.8.55, tidak lagi ditulis/dibaca jalur utama.
CREATE TABLE IF NOT EXISTS sync_tombstones (
  user_id TEXT PRIMARY KEY,
  deleted_at INTEGER NOT NULL,
  link_id TEXT
);

-- Generasi sync monotonik per user: naik tiap PUT/DELETE, tidak
-- pernah reset. expectedVersion wajib sama dengan generasi kini.
CREATE TABLE IF NOT EXISTS sync_state (
  user_id TEXT PRIMARY KEY,
  generation INTEGER NOT NULL DEFAULT 0,
  deleted_at INTEGER
);

-- Riwayat tombstone: SEMUA linkId yang pernah dihapus user ini.
-- Replay PUT link lama ditolak selamanya, bukan hanya link
-- terakhir. Tidak ikut retensi.
CREATE TABLE IF NOT EXISTS sync_link_history (
  user_id TEXT NOT NULL,
  link_id TEXT NOT NULL,
  deleted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, link_id)
);

-- Provenance: hash identitas sesi Muse yang tersimpan berisi
-- per pemilik. PUT akun lain membawa identitas sama ditolak
-- walau stamp dicopot/klaim tidak dideklarasikan. Dibersihkan
-- saat save kosong/DELETE/hapus akun.
CREATE TABLE IF NOT EXISTS sync_fingerprints (
  fingerprint TEXT PRIMARY KEY,  -- sha256 identitas sesi, bukan isi
  user_id TEXT NOT NULL REFERENCES users(id),
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_fingerprints_user ON sync_fingerprints(user_id);

-- Intent pengosongan save berisi, terbitan server, sekali pakai,
-- terikat user+link+versi+hash payload.
CREATE TABLE IF NOT EXISTS sync_empty_intents (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  link_id TEXT NOT NULL,
  expected_version INTEGER NOT NULL,
  payload_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_empty_intents_user ON sync_empty_intents(user_id,expires_at);

-- ID token Google sekali pakai (hash saja, kedaluwarsa = exp token).
CREATE TABLE IF NOT EXISTS google_token_replays (
  token_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

-- Bucket = hash SHA-256 terpotong; email/IP tidak plaintext.
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
);
CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
