# Model ancaman Akun & Premium Nodvane (1 Jan 2027, sync v2)

Keputusan Limes yang dikunci: login Google+email, Premium via akun
tanpa kode (Rp9.000/30 hari, Rp49.000 permanen), multi-akun,
sync sesi Muse otomatis tanpa tombol dan tanpa passphrase,
per akun Nodvane hanya status Gratis/Premium + satu sesi Muse
tertaut, lima kunci tampilan tetap Premium, tenggang offline
7 hari, email disamarkan.

## Model sync v2 (jujur, bukan end-to-end)
- Aplikasi mengirim payload JSON sesi Muse ke server lewat HTTPS
  sesudah login akun Nodvane. Server mengenkripsi AES-256-GCM
  dengan secret `SYNC_ENCRYPTION_KEY` (base64 32 byte, secret
  Worker, tidak di repo/DB/aplikasi), nonce acak per tulisan.
  AAD tulisan baru (metadata `aad:2`) = user_id + linkId +
  blob_version: ciphertext tidak bisa dipindah antar user/tautan
  atau di-rollback dengan metadata ditukar. Blob lama AAD
  user_id saja tetap terbaca, termigrasi pada PUT berikutnya.
  DB hanya menyimpan ciphertext base64url + metadata
  `{v:2,cipher:"aes-256-gcm",linkId,nonce,aad:2}`.
- Ini BUKAN enkripsi end-to-end dan bukan zero-knowledge:
  operator yang memegang secret Worker + isi DB secara teknis
  bisa membuka sesi tersimpan. Klaim publik tidak boleh menyebut
  sync ini end-to-end/terenkripsi dari ujung ke ujung.
- Tanpa passphrase berarti tidak ada lagi kunci yang hanya
  diketahui pengguna. Perlindungan sesi tersimpan = keamanan
  akun Nodvane (login Google/email) + secret server + HTTPS.
- Secret hilang/berganti: sesi tersimpan tidak terbaca lagi
  (GET menjawab 410 taut ulang; secret hilang/invalid menjawab
  503 dan `/auth/config` sync=false). Pemulihan = pengguna
  DELETE lalu taut ulang dari perangkat yang sesinya masih ada.
  Secret wajib dicadangkan owner di luar repo; rotasi secret
  tanpa re-enkripsi = semua sesi tersimpan hangus.
- Blob legacy v1 (enkripsi passphrase di HP, metadata KDF):
  tidak dibaca dan tidak ditimpa. GET 410 "sesi lama tidak
  terbaca, taut ulang", PUT 409 "sesi lama, taut ulang", utuh
  sampai DELETE eksplisit, sesudah itu taut ulang v2.
- Tautan set sesi: akun kosong PUT pertama tersimpan; update
  hanya dari linkId yang sama (version naik); linkId beda 409
  "sesi sudah tertaut" dan blob lama utuh, pengguna memakai
  akun Nodvane kosong lain atau DELETE eksplisit dulu. Ini
  mencegah set lokal lain menimpa sesi tersimpan diam-diam.
- Anti-rollback: PUT client baru wajib `expectedVersion` (body)
  atau `If-Match` (header) = versi blob terakhir yang dilihat;
  mismatch 409 "versi sesi berubah", replay payload lama tidak
  menimpa versi baru. TRANSISI: app 0.8.27 belum mengirimnya,
  field absen masih diterima mode legacy last-write-wins
  (audit `legacy-no-version`) agar sync app lama tidak rusak;
  penegakan penuh sesudah app mengirim expectedVersion.
- Tombstone mengingat linkId yang dihapus: replay PUT linkId
  lama sesudah DELETE ditolak 409, taut ulang wajib linkId baru.
- Semua respons API `cache-control: no-store`. Rate limit PUT
  sync dinilai sebelum parse body; DELETE sync/akun ber-rate-limit.
- Anti-IDOR: user_id selalu dari token sesi, sisipan user_id di
  body/query diabaikan; user lain tidak bisa baca/timpa/hapus
  blob milik akun lain (terbukti tes). Token tanpa/kedaluwarsa/
  revoked = 401.

## Aset
1. Sesi Muse pengguna (paling sensitif: membuka akun Muse).
2. Akun Nodvane + status Premium.
3. Uang pembayaran Lynk.
4. Secret `SYNC_ENCRYPTION_KEY` (membuka semua sesi tersimpan
   bila digabung isi DB).

## Ancaman dan jawaban
- Akun Nodvane diambil alih: penyerang mendapat status Premium
  dan bisa GET sesi Muse terdekripsi dari server (server yang
  membuka, bukan penyerang). Tidak ada passphrase yang menahan.
  Jawaban yang ada: login Google/email terverifikasi, rate limit
  login/register/sync, audit tanpa isi sesi, email disamarkan.
  Sisa risiko ini nyata dan diterima keputusan sync otomatis;
  wajib dinyatakan apa adanya ke pengguna, bukan disembunyikan.
- DB bocor tanpa secret: isi DB = hash password PBKDF2 100k
  (cap runtime Workers, di bawah OWASP 600k), hash token
  sesi/email, ciphertext sesi, status Premium, order. Tidak ada
  sesi polos, password polos, API key Lynk. Ciphertext tanpa
  secret tidak terbaca.
- DB + secret bocor bersama: semua sesi tersimpan bisa dibuka.
  Secret hanya di konfigurasi Worker owner; tidak pernah di
  repo, aplikasi, chat, atau log. Audit/log tidak memuat isi
  sesi, payload, ciphertext, atau secret.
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
  mencabut semua sesi login. Reset password tidak menghapus
  sesi sync tersimpan; menghapusnya wajib DELETE /sync/session
  atau DELETE /account.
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
  600k, kompensasi rate-limit login/register.
- Kuota free: 100k request/hari akun, D1 5jt baca/100k tulis
  per hari. Cukup awal 1000 pengguna (dugaan, bukan bukti);
  pantau, upgrade sebelum jebol.

## Yang tidak dilindungi
HP pengguna yang sudah dikuasai penyerang, akun Google/email
pengguna yang diambil alih di penyedianya, operator server yang
menyalahgunakan secret + DB, sesi Muse yang dicabut Meta.
