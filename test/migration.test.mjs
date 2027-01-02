import { test } from "node:test";
import assert from "node:assert/strict";
import { makeEnv, call, makeUser, SYNC_SECRET, link } from "./harness.mjs";

// File terpisah = proses terpisah: ensureSchema global per isolate
// belum pernah jalan, seperti cold start Worker di atas DB lama.
test("skema lama dimigrasi idempoten oleh worker (ensureSchema)", async () => {
  const oldSchema = `
    CREATE TABLE users(id TEXT PRIMARY KEY,email TEXT NOT NULL UNIQUE,
      email_verified_at INTEGER,password_hash TEXT,created_at INTEGER NOT NULL,
      deleted_at INTEGER);
    CREATE TABLE identities(provider TEXT NOT NULL,subject TEXT NOT NULL,
      user_id TEXT NOT NULL,created_at INTEGER NOT NULL,
      PRIMARY KEY(provider,subject));
    CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,revoked_at INTEGER);
    CREATE TABLE email_tokens(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,
      purpose TEXT NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER);
    CREATE TABLE entitlements(user_id TEXT PRIMARY KEY,plan TEXT NOT NULL,
      premium_until INTEGER,revoked_at INTEGER,revoke_reason TEXT,
      updated_at INTEGER NOT NULL);
    CREATE TABLE orders(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,plan TEXT NOT NULL,
      price_idr INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
      lynk_ref_id TEXT UNIQUE,created_at INTEGER NOT NULL,paid_at INTEGER);
    CREATE UNIQUE INDEX idx_orders_one_pending ON orders(user_id,plan) WHERE status='pending';
    CREATE TABLE payment_events(message_id TEXT PRIMARY KEY,order_id TEXT,
      event TEXT NOT NULL,result TEXT NOT NULL,received_at INTEGER NOT NULL);
    CREATE TABLE sync_blobs(user_id TEXT PRIMARY KEY,ciphertext TEXT NOT NULL,
      metadata TEXT NOT NULL,blob_version INTEGER NOT NULL,updated_at INTEGER NOT NULL);
    CREATE TABLE sync_tombstones(user_id TEXT PRIMARY KEY,deleted_at INTEGER NOT NULL,
      link_id TEXT);
    CREATE TABLE rate_limits(bucket TEXT NOT NULL,window_start INTEGER NOT NULL,
      count INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(bucket,window_start));
    CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id TEXT,
      action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  `;
  const env = makeEnv(oldSchema);
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const u = await makeUser(env, "migrasi@example.com");
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(120), payload: JSON.stringify({ accounts: ["migrasi"] }),
      expectedVersion: 0 }, u.auth);
  assert.equal(r.status, 200);
  const cols = env._db.prepare("PRAGMA table_info(sessions)").all()
    .map((c) => c.name);
  assert.ok(cols.includes("auth_at") && cols.includes("last_seen_at"));
  // Kolom 0.8.56 ikut terbentuk di DB lama.
  assert.ok(cols.includes("auth_epoch"));
  const userCols = env._db.prepare("PRAGMA table_info(users)").all()
    .map((c) => c.name);
  assert.ok(userCols.includes("auth_epoch"));
  const orderCols = env._db.prepare("PRAGMA table_info(orders)").all()
    .map((c) => c.name);
  assert.ok(orderCols.includes("fulfil_token"));
  const blobCols = env._db.prepare("PRAGMA table_info(sync_blobs)").all()
    .map((c) => c.name);
  assert.ok(blobCols.includes("empty"));
  const tables = env._db.prepare(
    "SELECT name FROM sqlite_master WHERE type='table'").all().map((t) => t.name);
  for (const t of ["sync_state", "sync_link_history", "sync_empty_intents",
    "google_token_replays"]) assert.ok(tables.includes(t), t);
  r = await call(env, "GET", "/sync/session", null, u.auth);
  assert.equal(r.status, 200);
});
