# Chunk paste Worker nodvane-account — siap kirim browser

Disiapkan 1 Jan 2027 ~11.53 WIB. Sumber: `src/core.js` + `src/index.js`
(adapter Brevo termasuk), digenerate `npm run build:paste`, tes backend
33/33 PASS termasuk guard paste tidak basi, `node --check` OK, tidak ada
nilai secret di bundle.

- File utuh: `worker-paste.js` — 52.311 char / 52.317 byte
- SHA-256 utuh: `b18e94c9a0057516db10d27e6607e0c8c3c4b0da551b9861877be866400e1a64`
- 11 chunk di `chunks/`, masing-masing ≤5.000 char, potong di batas baris.
- Gabungan part-00..part-10 persis sama dengan worker-paste.js (cmp OK).

## Cara paste di dashboard Cloudflare

1. Workers & Pages > `nodvane-account` > Edit code.
2. Select all (Ctrl+A), hapus isi editor.
3. Paste berurutan part-00, part-01, ..., part-10 TANPA pemisah/jeda
   tambahan — tiap chunk sudah berakhir newline kecuali chunk terakhir.
   Jangan paste header/nomor chunk; isi file apa adanya.
4. Deploy. Pastikan binding D1 `DB`, var `GOOGLE_CLIENT_ID` dan
   `MAIL_FROM=Nodvane <yfujust@gmail.com>`, secret `BREVO_API_KEY` dan
   `LYNK_MERCHANT_KEY` tidak tertimpa/hilang sesudah deploy.
5. Verifikasi: GET https://nodvane-account.yfujust.workers.dev/health ok,
   lalu /auth/config harus google=true, email=true (checkout masih false
   sampai vars Lynk diisi).

## Chunk

| File | Byte | SHA-256 |
|---|---:|---|
| part-00.txt | 4946 | a3d781ab29a82baf8ddd272ffad35c408e2037d0dc1885531f1aec03ff8b1894 |
| part-01.txt | 4951 | 34441f29c286fa2602fd4de28baad1ddfa2dd2378da8fceabf699a656ebab134 |
| part-02.txt | 4983 | 06ec365be779d87c7563693586dff06b78e64c337c28afabe1684e132e5359d1 |
| part-03.txt | 4955 | 7b2893d941d16333703727bbf64bc53c02ceba2de5d6e6c1fad3db02534a6080 |
| part-04.txt | 4925 | 8b65730782a5a1ac71b9510f67bf6b0c19ca5c22be53c87869ad026bc5fef841 |
| part-05.txt | 4985 | bd126c068d795be23df6971a48aba9741014c27b398061b59fa73a16c80026c8 |
| part-06.txt | 5000 | a7208e00889164c7dfc2d2ca84e2232f5a1aa912b5d8293a40afbcf40dcad133 |
| part-07.txt | 4960 | 2db90758dc5fba447bfe37210d949a78fb694c92c7f42282014f76a26877b6c5 |
| part-08.txt | 4988 | 02023db1603a254557fe32b2c790ed3bdcb475969423419237f6a252d57ee720 |
| part-09.txt | 4946 | 1cb76262a205462bcae7e8d345d3d661edec0393ccf6de6f755512147832d502 |
| part-10.txt | 2678 | a35676bf73c763404e9bdb449e70cb8577b0e20f12181714ecfbaedb15845ee8 |
