#!/usr/bin/env bash
set -euo pipefail

install_optional_tools() {
  if command -v pkg >/dev/null 2>&1; then
    pkg install -y nmap tor curl openssl whois dnsutils traceroute netcat-openbsd
  elif command -v apt-get >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ]; then
      apt-get update
      apt-get install -y nmap tor curl openssl whois dnsutils traceroute netcat-openbsd
    elif command -v sudo >/dev/null 2>&1; then
      sudo apt-get update
      sudo apt-get install -y nmap tor curl openssl whois dnsutils traceroute netcat-openbsd
    else
      echo "[X] Debian paketlerini kurmak için root veya sudo gerekir; AlfSec yerleşik motorları rootsuz çalışır."
      exit 1
    fi
  elif command -v brew >/dev/null 2>&1; then
    brew install nmap tor curl openssl whois bind traceroute netcat
  elif command -v winget >/dev/null 2>&1; then
    winget install --id Insecure.Nmap --exact
    winget install --id TorProject.Tor --exact
    winget install --id cURL.cURL --exact
    winget install --id ShiningLight.OpenSSL --exact
  else
    echo "[X] Desteklenen paket yöneticisi bulunamadı. Yerleşik AlfSec motorları yine de kullanılabilir."
    exit 1
  fi
}

if [ "${1:-}" = "--tools" ]; then
  install_optional_tools
  exit 0
fi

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
echo "[i] İsteğe bağlı araçlar: ./install.sh --tools (paket yöneticisinin izinleri gerekebilir)"
