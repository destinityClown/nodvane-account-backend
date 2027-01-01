# Backend Akun & Premium Nodvane

Status: **terdeploy di Cloudflare (Worker + D1 `nodvane-account`,
health ok, webhook Test URL Lynk resmi berhasil 31 Des 2026,
Merchant Key terpasang sebagai secret owner).** Live
`/auth/config` google/email/checkout masih `false` (1 Jan 2027):
login Google, email transaksional, dan checkout belum bisa dipakai
dan pembayaran nyata belum teruji. Jangan klaim Premium bisa
dibeli. Tes lokal: `npm test`.

Endpoint: /health, /auth/config|register|login|google|
verify-email|request-reset|reset|logout, /me,
/premium/checkout|status|orders/:id, /webhooks/lynk,
PUT/GET/DELETE /sync/session, DELETE /account,
POST /admin/premium/revoke.

`/auth/config` menyatakan kesiapan per plan
(checkoutMonthly/checkoutPermanent, checkout = salah satu),
googleClientId publik (null bila belum dikonfigurasi), dan
sync (true hanya bila secret SYNC_ENCRYPTION_KEY valid 32 byte
terpasang; sync sesi otomatis v2 tanpa passphrase, enkripsi
AES-256-GCM server-side, bukan end-to-end — THREAT-MODEL.md);
config/health `Cache-Control: no-store`. Checkout hanya mensyaratkan
plan itu sendiri. Tanpa konfigurasi lengkap endpoint terkait
menjawab 501.

Pembayaran jalur checkout-link Lynk + utm_content token order +
webhook Merchant Key. API key Lynk tidak dibutuhkan dan tidak
boleh masuk aplikasi. Bukti resmi: FAQ Open API Lynk.id
(https://lynk.id/faq/detail/faq-open-api-lynkid) — payment.received,
payment.expired, rumus X-Lynk-Signature, UTM dikembalikan di
items[].utm_params, API_ACCESS_DISABLED bila akses API belum aktif
(jalur link tidak bergantung itu, dugaan wajib uji akun owner).

Bundle paste dashboard di `paste-dashboard/` dihasilkan mekanis
dari src: ubah src lalu `npm run build:paste` (tes menjaga bundle
tidak basi). Lihat THREAT-MODEL.md dan DEPLOY-CHECKLIST.md.
