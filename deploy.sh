#!/usr/bin/env bash
set -e

echo "=== Memasang dan Menjalankan Bitcent (BCT) Consensus Node ==="
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$APP_DIR"

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js belum terpasang. Memasang Node.js 20 LTS..."
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi

if ! command -v pm2 >/dev/null 2>&1; then
  echo "Memasang PM2 agar node berjalan 24/7..."
  npm install -g pm2
fi

pm2 delete bitcent-node >/dev/null 2>&1 || true
PORT=3000 pm2 start server.js --name bitcent-node
pm2 save

echo "=== Selesai! Bitcent Node aktif di port 3000 ==="
pm2 status bitcent-node
