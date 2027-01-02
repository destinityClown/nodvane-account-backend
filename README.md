# Backend Akun & Premium Nodvane

Status: **terdeploy di Cloudflare (Worker + D1 `nodvane-account`,
health ok).** Live `/auth/config` google/email/checkout/sync
`true` (terverifikasi 1–2 Jan 2027). Kode 0.8.55 (pengerasan
audit keamanan 0.8.54) belum terdeploy dari lane ini. Tes lokal:
`npm test`.

Endpoint: /health, /auth/config|register|login|google|
verify-email|request-reset|reset|logout, /me,
/premium/checkout|status|orders/:id, /webhooks/lynk,
PUT/GET/DELETE /sync/session, POST /sync/session/empty-intent,
DELETE /account, POST /admin/premium/revoke.
Tidak ada lagi POST /sync/owner-check (oracle): klaim basis
lokal dikirim sebagai `claimOwnerEmail` (email penuh) pada PUT
pertama dan dinilai atomik di dalam INSERT; 409
`basis milik akun lain` berarti save pemilik lama masih ada.

Kontrak klien 0.8.55:
- PUT /sync/session wajib `expectedVersion` = generasi kini
  (dari GET/PUT/DELETE/GET-404 `blobVersion`; 0 hanya user yang
  belum pernah sync). Generasi monotonik, tidak reset sesudah
  DELETE; linkId lama yang pernah dihapus ditolak selamanya.
- Set kosong menimpa save berisi wajib intent:
  POST /sync/session/empty-intent {linkId, expectedVersion,
  payloadHash=sha256 hex payload persis} lalu PUT dengan
  `emptyIntentToken`. `explicitEmpty` diabaikan server.
- verify-email {token, password}: password ditetapkan pemilik
  mailbox saat verifikasi; tanpa password, password awal
  register dihapus (tetapkan lewat reset).
- DELETE /sync/session, DELETE /account, empty-intent wajib
  auth segar (login ≤30 menit) atau {password}; gagal =
  401 {code:"reauth_required"}. Sesi absolut 30 hari, idle 14 hari.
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
