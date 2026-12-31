# Gerbang deploy — semua wajib bukti, bukan klaim
- [ ] Dua produk Lynk owner: Rp9.000/30 hari, Rp49.000 permanen;
      checkout_url + block_id dicatat (bukan API key).
- [ ] Webhook uji nyata Lynk diterima: bentuk payload, grandTotal
      vs fee, utm_params, tanda tangan cocok. Parser disesuaikan
      dari bukti itu, bukan sebaliknya.
- [ ] Google OAuth client ID owner; login Google uji HP.
- [ ] Email transaksional hidup; verifikasi + reset uji nyata.
- [ ] D1 dibuat owner, schema diterapkan, database_id diisi.
- [ ] Secret diisi owner via wrangler: LYNK_MERCHANT_KEY,
      RESEND_API_KEY, ADMIN_TOKEN. Nilai tidak lewat chat/repo.
- [ ] Uji beban login PBKDF2 di Workers Free; keputusan Paid
      bila kena limit CPU.
- [ ] Uji: register/login/Google/tautan email, checkout dua plan,
      webhook palsu ditolak, webhook ganda idempoten, refund
      manual cabut, sync put/get/delete->get 404, passphrase
      salah di aplikasi, uninstall->install->sesi pulih di HP.
- [ ] Aplikasi: toggle Sync mati bawaan semua panel, buat
      passphrase saat menyalakan + peringatan hilang tidak pulih,
      email disamarkan, status satu sumber, tenggang 7 hari.
- [ ] Serangan ulang Firefly + Alger atas backend terdeploy uji.
Baru sesudah itu deploy produksi + pembayaran nyata nominal plan.
