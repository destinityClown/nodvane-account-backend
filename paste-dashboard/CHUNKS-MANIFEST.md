# Chunk paste Worker nodvane-account — siap kirim browser

Disiapkan 2 Jan 2027 (pengerasan keamanan 0.8.55). Sumber:
`src/core.js` + `src/index.js`, digenerate `npm run build:paste`.
Tes backend 58/58 PASS termasuk guard paste tidak basi. Tidak ada
nilai secret di bundle.

- File utuh: `worker-paste.js` — 95114 char / 95124 byte
- SHA-256 utuh: `b2adf593570f8a4484d6c851e8a0f8e9cd47b964eae5e9699359202cab91de2e`
- 20 chunk di `chunks/`, masing-masing ≤5.000 char,
  potong di batas baris.
- Gabungan part-00.txt..part-19.txt persis sama dengan worker-paste.js.

## Cara paste di dashboard Cloudflare

1. Workers & Pages > `nodvane-account` > Edit code.
2. Select all (Ctrl+A), hapus isi editor.
3. Paste berurutan part-00.txt sampai part-19.txt TANPA pemisah/jeda
   tambahan — tiap chunk sudah berakhir newline kecuali chunk terakhir.
   Jangan paste header/nomor chunk; isi file apa adanya.
4. Deploy. Pastikan binding D1 `DB`, vars Google/Lynk/MAIL_FROM,
   dan secret yang sudah ada tidak tertimpa/hilang sesudah deploy.
   Cron retensi harian: Settings > Triggers > Cron `17 3 * * *`
   (paste dashboard tidak memasangnya; retensi oportunistik tetap
   jalan tanpa cron).
5. Verifikasi: GET https://nodvane-account.yfujust.workers.dev/health ok,
   lalu /auth/config google/email/checkout/sync sesuai konfigurasi.

## Chunk

| File | Byte | SHA-256 |
|---|---:|---|
| part-00.txt | 4990 | a65e25946754aee12e5e74cb76b60284143aaa6637a00870072a785d39883c05 |
| part-01.txt | 4971 | bc1664eb46961b30bfd88e30b5e59800c75132d3d20d4ff816b76eae06696324 |
| part-02.txt | 4962 | 5e1d72fc3df212de71b392431a20853fb514ba3888aa860ca7fc6fb60eaff008 |
| part-03.txt | 4990 | e876083d422c2c88ab87a4cb11c67e75d11c97f46a9a11ace91e20c02d11aed2 |
| part-04.txt | 4951 | 50a10db286c16c66c5fe5e01042abad02ef6f451849d1e2c8711fbae012d7eb1 |
| part-05.txt | 4788 | 24fd09bf9eaf7f265a6dc8d73fa60ff4fb17dad874f428a6f6e509bf3ddcbcd3 |
| part-06.txt | 4935 | 12af1573bf92a46513df0c4b7bd9247a98891b578485c6cca8699403860ac8cb |
| part-07.txt | 4953 | a494e56adc8b4a76639fcfd25f3ce110faf9ab8a286865cecece904cbb0e7f8c |
| part-08.txt | 4975 | a32a26c98f025a69efb0b85fd34fbebb3a0317bd89244b3949f0bce5bbdb481f |
| part-09.txt | 4994 | 262cf00185421fb5ce4d964c856f28ed36f9a1b3dd2b69a43350717a3cd0766e |
| part-10.txt | 4959 | aff7fa6bfdc13939fed7c7aa59dfb09591076340e72cbc055ecd2f9341db30ea |
| part-11.txt | 4969 | 2809717d3c00130e4ec71194b87355cf5913c7b17d38e603f454d13cb4de398a |
| part-12.txt | 4957 | eb6034613afe0d48ba84058af5b1fbf4e0f38bc03d83419f8ecf51ddcb081262 |
| part-13.txt | 4961 | 2fe6f7e0a0641a3fe1c381eb3f369413dfa824b945626495cd4ba7ca3137dba1 |
| part-14.txt | 4962 | 24c8441dfca82725c8e00347eff1bae753c27f73a53e473d86d163fe8df41f07 |
| part-15.txt | 4973 | b9ababcc9a539a209e081d25d56179be24e00c1a7e19fdbe9f2c7961bc187abb |
| part-16.txt | 4958 | e14e04304127b918597b63bcbdeb13d50be8beada4f36b585bc1681bca4094e2 |
| part-17.txt | 4947 | ac8f51d6b914c15da7214c79b5da6c21bbc5bda00b591322c9b15d949ab90ffa |
| part-18.txt | 4983 | 45ef0b87e628df8533f7635b996a601b5a978302a54d816404495fb34e04f546 |
| part-19.txt | 946 | d50e8bfe898c0d33e8ff4acd8f2c9b71ebecf86922ba7da51d1b59dd0beded5a |
