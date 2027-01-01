# Chunk paste Worker nodvane-account — siap kirim browser

Disiapkan 1 Jan 2027 (sync v2 otomatis). Sumber: `src/core.js` +
`src/index.js`. digenerate `npm run build:paste`. tes backend
40/40 PASS termasuk guard paste tidak basi. tidak ada nilai
secret di bundle.

- File utuh: `worker-paste.js` — 62.995 char / 63.001 byte
- SHA-256 utuh: `6417b1a8618ce80641692e52e0310396e290ba6aa53e0ed8a802a87d4504f3fb`
- 13 chunk di `chunks/`. masing-masing ≤5.000 char. potong di batas baris.
- Gabungan part-00..part-12 persis sama dengan worker-paste.js.

## Cara paste di dashboard Cloudflare

1. Workers & Pages > `nodvane-account` > Edit code.
2. Select all (Ctrl+A). hapus isi editor.
3. Paste berurutan part-00 sampai part-12 TANPA pemisah/jeda
   tambahan — tiap chunk sudah berakhir newline kecuali chunk terakhir.
   Jangan paste header/nomor chunk; isi file apa adanya.
4. Deploy. Pastikan binding D1 `DB`. vars Google/Lynk/MAIL_FROM.
   dan secret yang sudah ada tidak tertimpa/hilang sesudah deploy.
   Secret `SYNC_ENCRYPTION_KEY` (base64 32 byte) wajib terpasang
   sebagai secret Worker agar sync v2 jalan; tanpa itu
   `/auth/config` sync=false dan PUT/GET /sync/session v2 503.
5. Verifikasi: GET https://nodvane-account.yfujust.workers.dev/health ok.
   lalu /auth/config google/email/checkout/sync sesuai konfigurasi.

## Chunk

| File | Byte | SHA-256 |
|---|---:|---|
| part-00.txt | 4990 | a65e25946754aee12e5e74cb76b60284143aaa6637a00870072a785d39883c05 |
| part-01.txt | 4967 | a69da967f5338b4403c500533900817bf75f5cda0498aa684015e85f76179d06 |
| part-02.txt | 4987 | 2b266c78e9b764e6a98955b40faab62a7dc3e4eafc46d53087b72bea685865a1 |
| part-03.txt | 4967 | ba8236705c272b06f4f9a9e7f4b5541b647b9f94127bc25eb958558bca4d3f82 |
| part-04.txt | 4956 | 3a1b74fde7e762c831b19987832a6a2753331522942e4641ee9df60c69bff8aa |
| part-05.txt | 4928 | 01cf1208aaf7e72a297a47d8b439284d527688d16f0358c820729d8bfcd9a35b |
| part-06.txt | 4947 | 4f0a234db97678573648c6c093e9a0f1845d35019b18f07b2c1940bc77c1d0bb |
| part-07.txt | 5002 | 2ea08604f99706de4aadfb0f1f2b2019e9d95a807a980562321ce54361df801a |
| part-08.txt | 4931 | cee3d5b5883eae5b2015832c8ca526b1b91eaa34a529f8a71409aeb5c5340feb |
| part-09.txt | 4952 | 3096924efa38669988bf2e3ced1b3d67638eb2fffb14aac98d5dbd52cc9a4ebb |
| part-10.txt | 4976 | e682acdfbdb4b76136a318be04d6296ca09bf3fafc85632de816199ca8892d60 |
| part-11.txt | 4952 | 62ae6e5b8f95ef75c030a5f9208038222a32ef402c159cf3f93e8b062a2045c5 |
| part-12.txt | 3446 | adafb2e55f926673b1e10259078df2adad4fb29f5f8d044b94c124d77b1fe81e |
