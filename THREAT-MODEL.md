# Model ancaman Akun & Premium Nodvane (2 Jan 2027, sync v2 + pengerasan 0.8.57)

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
  AAD tulisan baru (metadata `aad:3`) = user_id + linkId +
  blob_version + hitungan akun/external/profil/kosong + owner:
  ciphertext tidak bisa dipindah antar user/tautan, di-rollback,
  atau metadata hitungannya diubah. Blob aad:2 dan blob lama AAD
  user_id saja tetap terbaca, termigrasi pada PUT berikutnya;
  PUT update wajib blob lama terdekripsi (guard), kekosongan
  dinilai dari isi terdekripsi (Muse+external+cookie+profil),
  bukan metadata. Server menstempel ownerAccountId/
  ownerEmailMasked dari sesi; stamp klien tidak cocok ditolak.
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
- Anti-rollback: PUT wajib `expectedVersion` (body) atau
  `If-Match` (header) = generasi monotonik kini; tanpa versi
  400, mismatch 409 "versi sesi berubah". Generasi naik tiap
  PUT/DELETE dan tidak pernah reset.
- Riwayat tombstone mengingat SEMUA linkId yang pernah dihapus:
  replay PUT link lama ditolak 409 selamanya (A-B-A tertutup),
  taut ulang wajib linkId baru. INSERT/UPDATE/DELETE kondisional
  satu transaksi: race PUT vs DELETE tidak menghidupkan blob.
- Klaim basis lokal dinilai di semua cabang PUT (`claimOwnerEmail`
  email penuh; mask ditolak, stamp mask-only ditolak): syarat
  "save pemilik lama berisi tidak ada" atomik di pernyataan
  tulis, respons gagal seragam konflik versi, bucket klaim
  10/jam/akun, tanpa endpoint owner-check oracle. Save kosong
  pemilik tidak memblokir; legacy tak terbaca memblokir.
  0.8.57: klaim dicocokkan per inbox ternormalisasi (alias
  pemilik tidak meloloskan), klaim payload kosong diabaikan
  (bukan oracle), bucket klaim per akun+target+IP, dan
  fingerprint hash identitas sesi (uuid/id akun + kunci
  cookie) menolak PUT akun lain atas sesi yang masih
  tersimpan berisi milik akun pertama walau stamp dicopot
  dan klaim tidak dideklarasikan; fingerprint bersih saat
  save kosong/DELETE/hapus akun sehingga pewarisan sesudah
  unlink tetap jalan.
  Batas jujur: payload yang pemiliknya BELUM pernah menyimpan
  (atau sudah unlink/kosong) tetap tidak bisa dibedakan
  server dari set baru milik penyerang — penyimpan pertama
  menang. Elemen sesi yang identitasnya diubah penyerang
  juga lolos fingerprint (isi sesinya sendiri yang rusak).
  Sesi Muse yang sama sah dipakai dua akun Nodvane sekaligus
  akan tertolak di akun kedua selama akun pertama menyimpan
  berisi: itu model produk (akun kedua kosong/default).
- GET/intent menilai generasi+tombstone: blob sisa restore
  sesudah DELETE tidak disajikan (404). DELETE sync blob
  hidup terbaca wajib CAS linkId+expectedVersion; blob mati
  tombstone beda-link, legacy, atau rusak cukup CAS generasi
  + re-auth (recovery tidak macet karena linkId lama hilang;
  GET 410 membawa linkId blob sendiri). PUT link baru
  mengganti blob mati dengan expectedVersion = generasi;
  blob legacy/rusak/beda-link diganti hanya dengan
  recoveryReplace eksplisit + re-auth segar. Junk bersarang
  ({a:{b:{}}}) dihitung kosong rekursif dan PUT menyusut
  jumlah sesi wajib re-auth: token sesi curian saja tidak
  mengosongkan/menyusutkan save. Sisa jujur: token curian
  tetap bisa GET sesi dan PUT ganti-isi jumlah sama —
  kompromi akun yang diterima model sync otomatis.
- Set kosong ketat (null/profil-saja termasuk) menimpa save
  berisi wajib intent terbitan server
  (terikat link+versi+hash payload, 5 menit, sekali pakai, auth
  segar); boolean explicitEmpty klien diabaikan.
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
- Webhook palsu: hanya tanda tangan v2 HMAC timestamp+raw body
  (v1 mati, delivery tanpa header v2 ditolak), order dicocokkan
  token buram utm_content, customerPay wajib rupiah utuh >=
  snapshot harga, block wajib cocok pada field block resmi,
  hanya order pending segar milik user aktif yang diaktifkan
  (paid=duplicate, refunded/expired/user terhapus ditolak),
  message_id applied tidak mengaktifkan dua kali sedangkan event
  rejected boleh diproses ulang sesudah payload/konfigurasi benar.
  Duplicate konkuren idempoten: entitlement terikat token
  transisi batch pemenang, satu pembayaran menumpuk sekali;
  record applied tidak ditimpa duplicate/rejected konkuren.
  Satu link payable per user: ganti plan/permanen aktif menutup
  pending plan lain.
  Terbukti: webhook Test URL Lynk resmi berhasil (31 Des 2026).
  Sisa: payload pembayaran nyata + grandTotal memuat fee atau
  tidak BELUM terbukti; wajib uji pembayaran nyata nominal plan.
- Refund/chargeback: FAQ resmi Lynk hanya mendokumentasikan
  payment.received + payment.expired. Pencabutan manual owner via
  /admin/premium/revoke (ADMIN_TOKEN acak berentropi cukup
  wajib — panjang saja tidak cukup, pola berulang ditolak;
  hilang/lemah/salah menjawab 401 seragam tanpa oracle
  konfigurasi; bucket attempt atomik per IP /64; hanya order
  paid, idempoten) + audit; entitlement dihitung ulang
  dari order paid tersisa, bukan dicabut total. Race refund
  vs webhook pembayaran sah: versi entitlement dibaca
  sebelum daftar order paid, CAS gagal lalu retry sehingga
  pembayaran baru tidak hilang dari hitungan. Jangan
  janjikan otomatis.
- Login: rate limit email+IP dan per IP (IPv6 per /64, rotasi
  privacy address tidak mengalahkan bucket) tanpa bucket
  per-email saja dan tanpa bucket global pra-autentikasi:
  keduanya tuas DoS pengunci korban/semua user. Sisa jujur:
  tebakan password terdistribusi banyak IP hanya dibatasi
  per IP + PBKDF2.
  PBKDF2 dummy untuk
  email tak dikenal (anti timing), jawaban register/reset
  seragam. Pre-hijack mati: password sah ditetapkan pemilik
  mailbox saat verify-email (tanpa password baru, password awal
  register dihapus); Google atas email belum terverifikasi
  memverifikasi + menghapus password awal + menaut. Reset/verify
  menaikkan auth_epoch + mencabut semua sesi (sesi login konkuren
  password-lama tidak selamat), reset juga melepas identity
  Google. Verify/reset ber-rate-limit per IP dan token dikonsumsi
  sebelum PBKDF2. Token email klaim slot atomik: burst konkuren
  tidak membatalkan kode pemilik; bucket kirim per inbox
  (alias plus/titik Gmail sama). Kirim email async + respons
  202 queued seragam anti enumerasi timing.
  Sesi absolut 30 hari + idle 14 hari; aksi destruktif wajib
  auth segar/password ulang/ID token Google segar sekali
  pakai (akun Google-only tidak macet). Tulisan destruktif
  dan PUT/checkout terikat sesi+auth_epoch di pernyataan
  tulisnya: request in-flight yang sesinya dicabut reset di
  tengah jalan tidak menyelesaikan tulisannya. ID token Google: iat/nbf/nonce
  divalidasi, sekali pakai, kid asing cooldown refresh JWKS.
- Hapus sync: baris blob dihapus dari DB hidup + riwayat tombstone,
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

- Entitlement prefs: field premium di payload adalah stamp
  server (distempel ulang saat PUT dan GET dari baris
  entitlement; field buatan klien dibuang). Prefs kosmetik
  Premium di profile tetap data klien: aplikasi wajib
  menggerbang tampilannya dengan status server. Memalsukan
  tampilan kosmetik di perangkat sendiri tidak bisa dicegah
  server dan tidak memberi Premium server apa pun.

## Yang tidak dilindungi
HP pengguna yang sudah dikuasai penyerang, akun Google/email
pengguna yang diambil alih di penyedianya, operator server yang
menyalahgunakan secret + DB, sesi Muse yang dicabut Meta.
