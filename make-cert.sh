#!/bin/sh
set -eu
umask 077
cd -- "$(dirname -- "$0")"
command -v openssl >/dev/null 2>&1 || { echo "openssl introuvable" >&2; exit 1; }
[ -L data ] && { echo "data est un lien : refus" >&2; exit 1; }
if [ -e data/key.pem ] || [ -L data/key.pem ] || [ -e data/cert.pem ] || [ -L data/cert.pem ]; then
  echo "data/key.pem ou data/cert.pem existe deja : refus d'ecraser" >&2
  exit 1
fi
mkdir -p data
chmod 700 data
if ! openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout data/key.pem -out data/cert.pem -subj "/CN=infrapilot.local" -addext "subjectAltName=DNS:infrapilot.local,DNS:localhost,IP:127.0.0.1"; then
  rm -f data/key.pem data/cert.pem
  echo "Echec openssl : fichiers partiels supprimes" >&2
  exit 1
fi
chmod 600 data/key.pem
echo data/cert.pem data/key.pem
