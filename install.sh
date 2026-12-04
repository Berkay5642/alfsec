#!/usr/bin/env bash
set -euo pipefail

if ! command -v node >/dev/null 2>&1; then
  echo "[!] Node.js bulunamadı."
  if command -v pkg >/dev/null 2>&1; then
    pkg update -y
    pkg install -y nodejs
  elif command -v apt >/dev/null 2>&1; then
    sudo apt update
    sudo apt install -y nodejs npm
  elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm nodejs npm
  else
    echo "[X] Node.js 18+ ve npm kurup yeniden deneyin."
    exit 1
  fi
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "[X] npm bulunamadı. npm kurup yeniden deneyin."
  exit 1
fi

if ! node -e 'const [major, minor] = process.versions.node.split(".").map(Number); if (major < 18 || (major === 18 && minor < 14)) process.exit(1)'; then
  echo "[X] AlfSec için Node.js 18.14 veya üzeri gereklidir."
  exit 1
fi

npm link --global
echo "[✓] Kurulum tamamlandı. Komut: alfsec doktor"
