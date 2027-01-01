# Gerbang deploy — semua wajib bukti, bukan klaim

Sudah terbukti live (31 Des 2026 – 1 Jan 2027): Worker + D1
`nodvane-account` terdeploy, health ok, schema diterapkan,
database_id terisi, Merchant Key terpasang sebagai secret owner,
webhook Test URL Lynk resmi berhasil. Live `/auth/config`
google/email/checkout masih `false`.

- [ ] Dua produk Lynk owner: Rp9.000/30 hari, Rp49.000 permanen;
      checkout_url + block_id per plan dicatat (bukan API key),
      produk tidak hidden saat pembayaran nyata diuji.
- [ ] Webhook pembayaran nyata Lynk diterima: bentuk payload,
      grandTotal vs fee, utm_params, tanda tangan cocok. Parser
      disesuaikan dari bukti itu, bukan sebaliknya.
- [ ] Google OAuth client ID owner; login Google uji HP.
- [ ] Email transaksional hidup (RESEND_API_KEY + MAIL_FROM);
      verifikasi + reset uji nyata.
- [x] D1 dibuat owner, schema diterapkan, database_id diisi.
- [x] LYNK_MERCHANT_KEY secret owner. RESEND_API_KEY + ADMIN_TOKEN
      belum terkonfirmasi; nilai tidak lewat chat/repo.
- [x] PBKDF2 server 100.000 (cap runtime Workers; 600k terbukti
      register live 500, keputusan Limes 1 Jan 2027).
- [ ] Uji: register/login/Google/tautan email, checkout dua plan,
      webhook palsu ditolak, webhook ganda idempoten, refund
      manual hitung ulang, sync put/get/delete->get 404,
      passphrase salah di aplikasi, uninstall->install->sesi
      pulih di HP.
- [ ] Aplikasi: toggle Sync mati bawaan semua panel, buat
      passphrase saat menyalakan + peringatan hilang tidak pulih,
      email disamarkan, status satu sumber, tenggang 7 hari.
- [ ] Serangan ulang Firefly + Alger atas backend terdeploy uji.
Baru sesudah itu pembayaran nyata nominal plan + klaim publik.
