#!/usr/bin/env bash
set -euo pipefail

CERT_DIR="$(cd "$(dirname "$0")/.." && pwd)/nginx/certs"
mkdir -p "$CERT_DIR"

openssl req -x509 -nodes -days 365 \
  -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$CERT_DIR/server.key" \
  -out "$CERT_DIR/server.crt" \
  -subj "/CN=localhost/O=SecuredSystemDesignPOC" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# Readable for everyone on purpose: this key only protects https://localhost on your own computer. The Nginx
# container drops the Linux capability that lets root read other people's files, so with 600 it cannot start on Linux.
# On a real server, give the key to root and keep it at 600.
chmod 644 "$CERT_DIR/server.key"
echo "Generated dev TLS cert in $CERT_DIR"
