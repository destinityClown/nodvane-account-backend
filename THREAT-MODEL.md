# Model ancaman Akun & Premium Nodvane (31 Des 2026)

Keputusan Limes yang dikunci: login Google+email, Premium via akun
tanpa kode (Rp9.000/30 hari, Rp49.000 permanen), sync sesi Muse
fitur pilihan mati bawaan hanya sesi bukan chat, passphrase
terpisah hilang tidak pulih, lima kunci tampilan tetap Premium,
tenggang offline 7 hari, email disamarkan.

## Aset
1. Sesi Muse pengguna (paling sensitif: membuka akun Muse).
2. Akun Nodvane + status Premium.
3. Uang pembayaran Lynk.

## Ancaman dan jawaban
- Pengambilalihan ganda: akun Nodvane bocor memberi Premium +
  ciphertext sesi. Ciphertext diserang offline tanpa batas server.
  Jawaban: enkripsi di HP (AES-256-GCM/XChaCha20-Poly1305),
  passphrase terpisah dari login, KDF minimum ditegakkan server
  pada metadata (Argon2id 64MiB/t3 atau PBKDF2-SHA256 600k),
  peringatan UI sebelum menyalakan, passphrase minimum di aplikasi
  (wajib ditegakkan sisi aplikasi, belum terbukti), unduh blob
  dibatasi laju + audit. Sisa risiko: passphrase lemah tetap bisa
  ditebak offline. Tidak bisa dihilangkan, hanya dinyatakan.
- Server/DB bocor: isi DB = hash password PBKDF2 100k (cap runtime Workers, di bawah OWASP 600k), hash token
  sesi/email, ciphertext sesi, status Premium, order. Tidak ada
  sesi polos, passphrase, password polos, API key Lynk.
- Webhook palsu: tanda tangan resmi Lynk (v2 HMAC timestamp+body,
  v1 sha256 grandTotal+refId+message_id+MerchantKey untuk delivery
  lama) diverifikasi timing-safe, order dicocokkan token buram
  utm_content, jumlah di bawah snapshot harga/bukan angka ditolak,
  blockId wajib hadir dan cocok bila block plan terkonfigurasi,
  hanya order pending segar milik user aktif yang diaktifkan
  (paid=duplicate, refunded/expired/user terhapus ditolak),
  message_id applied tidak mengaktifkan dua kali sedangkan event
  rejected boleh diproses ulang sesudah payload/konfigurasi benar.
  Terbukti: webhook Test URL Lynk resmi berhasil (31 Des 2026).
  Sisa: payload pembayaran nyata + grandTotal memuat fee atau
  tidak BELUM terbukti; wajib uji pembayaran nyata nominal plan.
- Refund/chargeback: FAQ resmi Lynk hanya mendokumentasikan
  payment.received + payment.expired. Pencabutan manual owner via
  /admin/premium/revoke (rate limit token salah + panggilan sah,
  hanya order paid, idempoten) + audit; entitlement dihitung ulang
  dari order paid tersisa, bukan dicabut total. Jangan janjikan
  otomatis.
- Login: rate limit per email, jawaban register/reset seragam
  (anti oracle), register ulang akun belum terverifikasi tidak
  menimpa password (anti pre-hijack, hanya kode baru ke pemilik
  email), email wajib terverifikasi sebelum Premium/sync,
  penautan Google hanya ke email terverifikasi, reset password
  mencabut semua sesi dan TIDAK memulihkan passphrase.
- Hapus sync: baris blob dihapus dari DB hidup + tombstone,
  GET sesudahnya 404. Cadangan D1 Time Travel (free 7 hari)
  kedaluwarsa sendiri; penghapusan instan dari cadangan tidak
  dijanjikan. Wajib uji hapus->unduh lagi sesudah deploy.
- Offline/server mati: aplikasi boleh memakai status Premium
  terakhir maks 7 hari dari cek online terakhir (graceUntil),
  bulanan tidak melewati premiumUntil. Cache bukan Premium
  selamanya; sesudah tenggang wajib cek online.
- PBKDF2 server: cap runtime Cloudflare Workers WebCrypto
  100.000 iterasi (600k melempar NotSupportedError, register live
  500 terbukti 1 Jan 2027; Workers Paid tidak menaikkan cap ini).
  Keputusan Limes 1 Jan 2027: turun ke 100.000, di bawah OWASP
  600k, kompensasi rate-limit login/register. KDF passphrase sync
  di HP tetap 600k (bukan server).
- Kuota free: 100k request/hari akun, D1 5jt baca/100k tulis
  per hari. Cukup awal 1000 pengguna (dugaan, bukan bukti);
  pantau, upgrade sebelum jebol.

## Yang tidak dilindungi
HP pengguna yang sudah dikuasai penyerang, passphrase yang
dibagikan pengguna, akun Google/email pengguna yang diambil alih
di penyedianya, sesi Muse yang dicabut Meta.
