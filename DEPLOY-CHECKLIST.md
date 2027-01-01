# Gerbang deploy — semua wajib bukti, bukan klaim

Sudah terbukti live (31 Des 2026 – 1 Jan 2027): Worker + D1
`nodvane-account` terdeploy, health ok, schema diterapkan,
database_id terisi, Merchant Key terpasang sebagai secret owner,
webhook Test URL Lynk resmi berhasil, live `/auth/config`
google/email/checkout true (1 Jan 2027). Sync v2 otomatis tanpa
passphrase: kode di repo, secret `SYNC_ENCRYPTION_KEY` wajib
dipasang owner sebagai secret Worker sebelum sync bisa dipakai
(config sync=false + PUT/GET v2 503 selama belum terpasang).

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
- [ ] SYNC_ENCRYPTION_KEY (base64 32 byte) terpasang sebagai
      secret Worker oleh owner + cadangan secret disimpan owner
      di luar repo. Secret hilang/berganti = sesi tersimpan
      tidak terbaca, pengguna taut ulang. Verifikasi sesudah
      pasang: `/auth/config` sync=true, google/email/checkout
      tetap true.
- [x] PBKDF2 server 100.000 (cap runtime Workers; 600k terbukti
      register live 500, keputusan Limes 1 Jan 2027).
- [ ] Uji: register/login/Google/tautan email, checkout dua plan,
      webhook palsu ditolak, webhook ganda idempoten, refund
      manual hitung ulang, sync v2 taut pertama/update link sama/
      link beda 409/blob legacy 409+410/delete->put baru,
      uninstall->install->sesi pulih otomatis di HP.
- [ ] Aplikasi: sync otomatis tanpa tombol/tanpa passphrase,
      pesan 409 sesi sudah tertaut + 410 taut ulang jelas,
      email disamarkan, status satu sumber, tenggang 7 hari.
      Klaim publik tidak menyebut sync end-to-end: enkripsi
      server-side, operator pemegang secret+DB bisa membuka.
- [ ] Serangan ulang Firefly + Alger atas backend terdeploy uji.
Baru sesudah itu pembayaran nyata nominal plan + klaim publik.
