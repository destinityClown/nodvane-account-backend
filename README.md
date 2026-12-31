# Backend Akun & Premium Nodvane

Status: **disiapkan lokal, belum terdeploy, belum teruji di
Cloudflare/Lynk nyata.** Tes lokal: `node --test test/`.

Endpoint: /health, /auth/register|login|google|verify-email|
request-reset|reset|logout, /me, /premium/checkout|status,
/webhooks/lynk, PUT/GET/DELETE /sync/session, DELETE /account,
POST /admin/premium/revoke.

Pembayaran jalur checkout-link Lynk + utm_content token order +
webhook Merchant Key. API key Lynk tidak dibutuhkan dan tidak
boleh masuk aplikasi. Bukti resmi: FAQ Open API Lynk.id
(https://lynk.id/faq/detail/faq-open-api-lynkid) — payment.received,
payment.expired, rumus X-Lynk-Signature, UTM dikembalikan di
items[].utm_params, API_ACCESS_DISABLED bila akses API belum aktif
(jalur link tidak bergantung itu, dugaan wajib uji akun owner).

Tanpa konfigurasi lengkap endpoint terkait menjawab 501.
Lihat THREAT-MODEL.md dan DEPLOY-CHECKLIST.md.
