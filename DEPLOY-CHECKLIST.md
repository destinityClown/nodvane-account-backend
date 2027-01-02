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
- [x] LYNK_MERCHANT_KEY + BREVO_API_KEY + SYNC_ENCRYPTION_KEY
      secret owner (nama saja terverifikasi wrangler 2 Jan 2027).
      ADMIN_TOKEN TIDAK terpasang di versi live: refund manual
      belum bisa dipakai sampai owner memasangnya sebagai secret
      acak berentropi cukup (generator acak ≥32 karakter base64/
      hex; kode 0.8.57 menolak pola berulang/frasa manusia dan
      menjawab 401 seragam untuk hilang/lemah/salah, jadi uji
      konfigurasi = token benar + orderId tak dikenal menjawab
      404, bukan 401). Nilai tidak lewat chat/repo.
- [x] Binding live tanpa ALLOW_DEV_TOKENS dan tanpa
      LYNK_TEST_MIN_AMOUNT_IDR (nama saja, versi aktif 2 Jan 2027;
      versi lama 1 Jan sempat memuat test-min, sudah tercabut).
      Kode 0.8.55 tidak membaca kedua flag itu sama sekali.
- [ ] Deploy 0.8.57: terapkan migrations/0001-0855.sql +
      0002-0856.sql + 0003-0857.sql (aditif; worker juga
      ensureSchema sendiri termasuk backfill email_inbox),
      paste/deploy worker, pastikan cron retensi terpasang, lalu
      uji kontrak klien baru (expectedVersion generasi, klaim
      alias+fingerprint, intent kosong ketat, PUT menyusut
      re-auth password/Google, recoveryReplace blob macet,
      DELETE CAS, verify set-password) di HP. Klien lama tanpa
      DELETE CAS akan gagal 400 fail-closed pada unlink, bukan
      bocor. Aplikasi wajib menangani 401 reauth_required pada
      PUT menyusut dan menggerbang prefs Premium dengan stamp
      server.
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
