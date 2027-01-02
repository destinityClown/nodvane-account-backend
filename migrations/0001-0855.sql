-- Migrasi backend Nodvane 0.8.55 — aditif & idempoten.
-- Aman dijalankan berulang: CREATE ... IF NOT EXISTS +
-- INSERT OR IGNORE backfill. Kolom baru (sessions.auth_at,
-- sessions.last_seen_at, email_tokens.created_at,
-- entitlements.version) ditambah Worker sendiri secara
-- idempoten (ensureSchema, ALTER ditelan bila kolom sudah ada)
-- karena ALTER ADD COLUMN SQLite tidak idempoten di SQL polos.
-- Terapkan: wrangler d1 execute nodvane-account --remote --file migrations/0001-0855.sql
CREATE TABLE IF NOT EXISTS sync_state (
  user_id TEXT PRIMARY KEY,
  generation INTEGER NOT NULL DEFAULT 0,
  deleted_at INTEGER
);
CREATE TABLE IF NOT EXISTS sync_link_history (
  user_id TEXT NOT NULL,
  link_id TEXT NOT NULL,
  deleted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, link_id)
);
CREATE TABLE IF NOT EXISTS sync_empty_intents (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  link_id TEXT NOT NULL,
  expected_version INTEGER NOT NULL,
  payload_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE TABLE IF NOT EXISTS google_token_replays (
  token_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_events_order ON payment_events(order_id,received_at);
CREATE INDEX IF NOT EXISTS idx_email_tokens_user ON email_tokens(user_id,purpose);
CREATE INDEX IF NOT EXISTS idx_email_tokens_expires ON email_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status,created_at);
CREATE INDEX IF NOT EXISTS idx_empty_intents_user ON sync_empty_intents(user_id,expires_at);
-- Hilang di DB produksi lama (terverifikasi 2 Jan 2027, nol grup
-- pending ganda): satu order pending per user+plan.
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_one_pending ON orders(user_id,plan) WHERE status='pending';
-- Backfill generasi dari blob hidup + deleted_at tombstone lama.
INSERT OR IGNORE INTO sync_state(user_id,generation,deleted_at)
  SELECT id,
    COALESCE((SELECT blob_version FROM sync_blobs WHERE user_id=users.id),0),
    (SELECT deleted_at FROM sync_tombstones WHERE user_id=users.id)
  FROM users;
-- Backfill riwayat dari tombstone satu-slot lama (link terakhir
-- yang diketahui; link yang terhapus lebih awal dari itu tidak
-- tercatat di skema lama dan tidak bisa direkonstruksi).
INSERT OR IGNORE INTO sync_link_history(user_id,link_id,deleted_at)
  SELECT user_id,link_id,deleted_at FROM sync_tombstones
  WHERE link_id IS NOT NULL;
