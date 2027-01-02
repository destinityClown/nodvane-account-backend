-- Migrasi backend Nodvane 0.8.56 — aditif.
-- Kolom baru ditambah Worker sendiri secara idempoten
-- (ensureSchema, ALTER ditelan bila kolom sudah ada) karena
-- ALTER ADD COLUMN SQLite tidak idempoten di SQL polos; file ini
-- untuk penerapan manual owner pada DB yang belum punya kolom
-- berikut. Jalankan SEKALI; bila kolom sudah ada, lewati barisnya.
-- Terapkan: wrangler d1 execute nodvane-account --remote --file migrations/0002-0856.sql
ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN fulfil_token TEXT;
ALTER TABLE sync_blobs ADD COLUMN empty INTEGER NOT NULL DEFAULT 0;
-- Backfill penanda kosong dari metadata aad:3 server-stamped.
UPDATE sync_blobs SET empty=1 WHERE empty=0
  AND json_valid(metadata)
  AND json_extract(metadata,'$.aad')=3
  AND json_extract(metadata,'$.empty')=1;
