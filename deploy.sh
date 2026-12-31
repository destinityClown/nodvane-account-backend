#!/usr/bin/env bash
# Deploy Worker + D1 Nodvane ke Cloudflare owner (yfujust@gmail.com).
# Merchant Key / API key TIDAK disentuh skrip ini.
set -euo pipefail
cd "$(dirname "$0")"

npx --yes wrangler@4 whoami

# 1) Buat D1 bila belum ada, ambil database_id
if grep -q 'GANTI_SETELAH_D1_DIBUAT' wrangler.toml; then
  OUT="$(npx --yes wrangler@4 d1 create nodvane-account 2>&1 || true)"
  echo "$OUT"
  DB_ID="$(echo "$OUT" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1 || true)"
  if [ -z "${DB_ID:-}" ]; then
    DB_ID="$(npx --yes wrangler@4 d1 list --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const a=JSON.parse(s);const r=a.find(x=>x.name==="nodvane-account");if(r)console.log(r.uuid||r.id||"")})')"
  fi
  test -n "$DB_ID"
  sed -i "s/GANTI_SETELAH_D1_DIBUAT/$DB_ID/" wrangler.toml
  echo "database_id terisi: $DB_ID"
fi

# 2) Terapkan schema ke D1 remote
npx --yes wrangler@4 d1 execute nodvane-account --remote --file=schema.sql

# 3) Deploy Worker
npx --yes wrangler@4 deploy

echo "Health:  https://nodvane-account.yfujust.workers.dev/health"
echo "Webhook: https://nodvane-account.yfujust.workers.dev/webhooks/lynk"
curl -s https://nodvane-account.yfujust.workers.dev/health || true
echo
