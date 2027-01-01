-- Nodvane D1 schema — paste di Cloudflare dashboard: D1 > database nodvane-account > Console > paste > Execute.
-- Jalankan SEKALI pada database kosong. Binding Worker harus bernama DB.
-- DIHASILKAN MEKANIS dari schema.sql oleh scripts/build-paste.mjs. JANGAN edit manual.

-- D1 backend Akun & Premium Nodvane. Terdeploy: Worker + D1
-- nodvane-account live; /auth/config live google/email/checkout
-- masih false (1 Jan 2027), pembayaran nyata belum teruji.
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
  deleted_at INTEGER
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
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS email_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  purpose TEXT NOT NULL,           -- 'verify' | 'reset'
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE TABLE IF NOT EXISTS entitlements (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  plan TEXT NOT NULL,              -- 'monthly' | 'permanent'
  premium_until INTEGER,           -- null = permanen
  revoked_at INTEGER,
  revoke_reason TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,             -- token buram di utm_content Lynk
  user_id TEXT NOT NULL REFERENCES users(id),
  plan TEXT NOT NULL,
  price_idr INTEGER NOT NULL,      -- snapshot harga keputusan owner
  status TEXT NOT NULL DEFAULT 'pending', -- pending|paid|expired|refunded
  lynk_ref_id TEXT UNIQUE,
  created_at INTEGER NOT NULL,
  paid_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at);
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

-- Blob sync sesi Muse v2: ciphertext AES-256-GCM server-side.
-- Metadata {v:2,cipher,linkId,nonce}; tanpa passphrase. Baris
-- legacy v1 (metadata kdf/passphrase) tidak dibaca/ditimpa:
-- GET 410, PUT 409, sampai DELETE eksplisit lalu taut ulang.
CREATE TABLE IF NOT EXISTS sync_blobs (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  ciphertext TEXT NOT NULL,        -- base64url AES-256-GCM, payload maks ~384 KiB
  metadata TEXT NOT NULL,          -- JSON {v:2,cipher,linkId,nonce}
  blob_version INTEGER NOT NULL,   -- monoton naik, anti rollback diam-diam
  updated_at INTEGER NOT NULL
);

-- Bukti hapus: baris blob hilang dari DB hidup; tombstone ini yang
-- dijawab endpoint status sesudah DELETE. Cadangan D1 Time Travel
-- kedaluwarsa sendiri (free 7 hari), dinyatakan ke pengguna.
-- link_id = tautan yang dihapus: PUT linkId lama sesudah DELETE
-- ditolak (anti-resurrection replay), taut ulang wajib linkId baru.
-- Migrasi DB lama: ALTER TABLE sync_tombstones ADD COLUMN link_id TEXT;
CREATE TABLE IF NOT EXISTS sync_tombstones (
  user_id TEXT PRIMARY KEY,
  deleted_at INTEGER NOT NULL,
  link_id TEXT
);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, created_at);
