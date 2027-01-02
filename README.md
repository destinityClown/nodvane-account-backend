# Backend Akun & Premium Nodvane

Status: **terdeploy di Cloudflare (Worker + D1 `nodvane-account`,
health ok).** Live `/auth/config` google/email/checkout/sync
`true` (terverifikasi 1–2 Jan 2027). Kode 0.8.57 (pengerasan
serang ulang 0.8.56, lane backend) belum terdeploy dari lane ini. Tes lokal:
`npm test`.

Endpoint: /health, /auth/config|register|login|google|
verify-email|request-reset|reset|logout, /me,
/premium/checkout|status|orders/:id, /webhooks/lynk,
PUT/GET/DELETE /sync/session, POST /sync/session/empty-intent,
DELETE /account, POST /admin/premium/revoke.
Tidak ada POST /sync/owner-check (oracle): klaim basis lokal
dikirim sebagai `claimOwnerEmail` (email penuh) dan dinilai
atomik di semua cabang PUT (INSERT maupun UPDATE); klaim gagal
menjawab 409 seragam `versi sesi berubah` seperti konflik versi
biasa. Save kosong pemilik lama tidak memblokir klaim; save
legacy tak terbaca tetap memblokir (fail-closed).

Kontrak klien 0.8.57 (di atas 0.8.56):
- PUT /sync/session wajib `expectedVersion` = generasi kini
  (dari GET/PUT/DELETE/GET-404 `blobVersion`; 0 hanya user yang
  belum pernah sync). Generasi monotonik, tidak reset sesudah
  DELETE; linkId lama yang pernah dihapus ditolak selamanya.
- Set kosong ketat (tanpa sesi/agent/cookie bermakna; elemen
  null/{} dan profil-saja termasuk kosong) menimpa save berisi
  wajib intent:
  POST /sync/session/empty-intent {linkId, expectedVersion,
  payloadHash=sha256 hex payload persis} lalu PUT dengan
  `emptyIntentToken`. `explicitEmpty` diabaikan server.
- verify-email {token, password}: password ditetapkan pemilik
  mailbox saat verifikasi; tanpa password, password awal
  register dihapus (tetapkan lewat reset).
- DELETE /sync/session wajib CAS {linkId, expectedVersion}
  persis blob hidup (tanpa blob/legacy cukup expectedVersion =
  generasi kini) + auth segar; DELETE /account dan empty-intent
  wajib auth segar (login ≤30 menit) atau {password}; gagal =
  401 {code:"reauth_required"}. Sesi absolut 30 hari, idle 14 hari.
- Stamp payload ownerEmailMasked tanpa ownerAccountId yang
  cocok ditolak (mask bukan identitas); server menstempel owner
  dari sesi. GET sync menilai generasi+tombstone: blob sisa
  restore sesudah DELETE menjawab 404, bukan disajikan.
- Refund manual wajib ADMIN_TOKEN acak berentropi cukup
  (≥32 karakter pola berulang/frasa manusia ditolak); hilang/
  lemah/salah semua menjawab 401 `ditolak` yang sama
  (fail-closed tanpa oracle konfigurasi).
- Klaim basis dicocokkan per inbox ternormalisasi (alias
  plus/titik Gmail pemilik tidak meloloskan); klaim payload
  kosong diabaikan. Fingerprint identitas sesi: PUT akun lain
  membawa sesi yang masih tersimpan berisi milik akun pertama
  ditolak 409 seragam walau stamp dicopot/tanpa klaim;
  sesudah pemilik unlink/kosong, pewarisan jalan lagi.
- PUT menyusut (jumlah sesi berkurang) wajib auth segar atau
  {password} / {googleIdToken, nonce}; junk bersarang
  dihitung kosong (intent wajib). Blob mati tombstone
  beda-link bisa diganti PUT link baru expectedVersion =
  generasi; blob legacy/rusak/beda-link macet bisa diganti
  {recoveryReplace:true} + re-auth. GET 410 membawa linkId
  blob sendiri. DELETE blob mati/legacy/rusak cukup CAS
  generasi + re-auth (linkId beda diabaikan).
- Payload tersimpan/GET distempel server `premium`
  {premium,plan,premiumUntil,graceUntil,checkedAt} dari
  entitlement; field premium buatan klien dibuang. Aplikasi
  menggerbang prefs kosmetik Premium dengan stamp/status
  server, bukan keberadaan prefs di profile.
- Re-auth destruktif menerima {googleIdToken, nonce} segar
  milik akun ini (sekali pakai): akun Google-only tidak
  macet sesudah 30 menit. Register/reset selalu 202
  emailDelivery "queued" (kirim async), bukan status kirim nyata.
- Login Google: kirim `nonce` yang sama ke Google dan body
  /auth/google bila nonce dipakai; ID token sekali pakai.

`/auth/config` menyatakan kesiapan per plan
(checkoutMonthly/checkoutPermanent, checkout = salah satu),
googleClientId publik (null bila belum dikonfigurasi), dan
sync (true hanya bila secret SYNC_ENCRYPTION_KEY valid 32 byte
terpasang; sync sesi otomatis v2 tanpa passphrase, enkripsi
AES-256-GCM server-side, bukan end-to-end — THREAT-MODEL.md);
config/health `Cache-Control: no-store`. Checkout hanya mensyaratkan
plan itu sendiri. Tanpa konfigurasi lengkap endpoint terkait
menjawab 501.

Pembayaran jalur checkout-link Lynk (host wajib lynk.id) +
utm_content token order + webhook v2 HMAC Merchant Key saja
(v1 mati). Jumlah wajib customerPay rupiah utuh >= harga
snapshot; tidak ada gerbang nominal tes di kode. API key Lynk
tidak dibutuhkan dan tidak boleh masuk aplikasi.

Bundle paste dashboard di `paste-dashboard/` dihasilkan mekanis
dari src: ubah src lalu `npm run build:paste` (tes menjaga bundle
tidak basi). Lihat THREAT-MODEL.md dan DEPLOY-CHECKLIST.md.
