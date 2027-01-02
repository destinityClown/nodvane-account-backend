// Tes 0.8.59: Gmail pertama apa pun sesudah database dihapus
// menerima save lokal. Klaim accountId lama dinilai persis
// klaim email, atomik di PUT, respons konflik seragam.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeEnv, call, makeUser, SYNC_SECRET, link } from "./harness.mjs";

const basis = JSON.stringify({ accounts: ["basis-sez-8"] });

test("0859 klaim accountId: pemilik absent diterima, hidup ditolak", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  // Database dihapus: pemilik klaim lama tidak ada sama sekali.
  // Gmail pertama apa pun (agetity) menerima basis lokal.
  const agetity = await makeUser(env, "agetity@gmail.com");
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(591), payload: basis, expectedVersion: 0,
      claimOwnerAccountId: "acc-lama-yfujust-0858",
      claimOwnerEmail: "yfujust@gmail.com" }, agetity.auth);
  assert.equal(r.status, 200);
  r = await call(env, "GET", "/sync/session", null, agetity.auth);
  assert.equal(r.status, 200);
  assert.deepEqual(JSON.parse((await r.json()).payload).accounts,
    ["basis-sez-8"]);
  // Pemilik hidup dengan save berisi: Gmail lain ditolak
  // seragam, tetap tanpa save, basis tidak bocor.
  const other = await makeUser(env, "lain0859@example.com");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(592), payload: basis, expectedVersion: 0,
      claimOwnerAccountId: agetity.me.accountId }, other.auth);
  assert.equal(r.status, 409);
  assert.deepEqual(await r.json(),
    { error: "versi sesi berubah", blobVersion: 0 });
  r = await call(env, "GET", "/sync/session", null, other.auth);
  assert.equal(r.status, 404);
  // Klaim accountId tidak valid / mask ditolak.
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(592), payload: basis, expectedVersion: 0,
      claimOwnerAccountId: "a***@gmail.com" }, other.auth);
  assert.equal(r.status, 400);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(592), payload: basis, expectedVersion: 0,
      claimOwnerAccountId: "pendek" }, other.auth);
  assert.equal(r.status, 400);
  // Klaim atas accountId sendiri tidak berarti, PUT normal.
  const own = await makeUser(env, "sendiri0859@example.com");
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(593),
      payload: JSON.stringify({ accounts: ["basis-sendiri"] }),
      expectedVersion: 0,
      claimOwnerAccountId: own.me.accountId }, own.auth);
  assert.equal(r.status, 200);
});

test("0859 klaim accountId cabang UPDATE + unlink mewariskan", async () => {
  const env = makeEnv();
  env.SYNC_ENCRYPTION_KEY = SYNC_SECRET;
  const owner = await makeUser(env, "pemilik0859@example.com");
  let r = await call(env, "PUT", "/sync/session",
    { linkId: link(594), payload: basis, expectedVersion: 0 },
    owner.auth);
  assert.equal(r.status, 200);
  // Laundering dua langkah cabang UPDATE tetap tertangkap.
  const b = await makeUser(env, "b0859@example.com");
  const empty = JSON.stringify({ accounts: [], externalAgents: [],
    profile: {}, profileReset: true });
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(595), payload: empty, expectedVersion: 0 }, b.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(595), payload: basis, expectedVersion: 1,
      claimOwnerAccountId: owner.me.accountId }, b.auth);
  assert.equal(r.status, 409);
  // Pemilik unlink: klaim dilepas, Gmail berikut menerima.
  r = await call(env, "DELETE", "/sync/session",
    { linkId: link(594), expectedVersion: 1 }, owner.auth);
  assert.equal(r.status, 200);
  r = await call(env, "PUT", "/sync/session",
    { linkId: link(595), payload: basis, expectedVersion: 1,
      claimOwnerAccountId: owner.me.accountId }, b.auth);
  assert.equal(r.status, 200);
});
