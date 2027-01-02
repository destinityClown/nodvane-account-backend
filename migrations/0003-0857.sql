-- Migrasi backend Nodvane 0.8.57 — aditif.
-- Worker juga menerapkan ini sendiri secara idempoten
-- (ensureSchema: CREATE TABLE IF NOT EXISTS + ALTER ditelan
-- bila kolom sudah ada + backfill email_inbox di JS karena
-- normalisasi alias Gmail tidak bisa dinyatakan persis di SQL).
-- File ini untuk penerapan manual owner. Jalankan SEKALI;
-- bila kolom/tabel sudah ada, lewati barisnya.
-- Terapkan: wrangler d1 execute nodvane-account --remote --file migrations/0003-0857.sql
ALTER TABLE users ADD COLUMN email_inbox TEXT;
CREATE TABLE IF NOT EXISTS sync_fingerprints (
  fingerprint TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_fingerprints_user ON sync_fingerprints(user_id);
-- Backfill kasar email_inbox = email persis; Worker menormalkan
-- alias (plus/titik Gmail) pada ensureSchema berikutnya untuk
-- baris yang masih NULL, jadi baris hasil backfill kasar ini
-- hanya benar untuk email tanpa alias. Lebih aman: lewati
-- UPDATE ini dan biarkan Worker mengisi dari NULL.
