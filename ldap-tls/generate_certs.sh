#!/usr/bin/env bash
# Script tạo Root CA và cấp chứng chỉ TLS cho OpenLDAP bằng OpenSSL (Linux / macOS / Git Bash)
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="$SCRIPT_DIR/certs"
mkdir -p "$CERT_DIR"

echo "=== Buoc 1: Tao khoa bi mat cho Root CA (ca.key) ==="
openssl genrsa -out "$CERT_DIR/ca.key" 4096

echo "=== Buoc 2: Tao chung chi goc tu ky cho Root CA (ca.crt) ==="
openssl req -x509 -new -nodes \
  -key "$CERT_DIR/ca.key" \
  -sha256 -days 365 \
  -subj "/C=VN/ST=Hanoi/L=Hanoi/O=Demo School/OU=IT Security/CN=Demo School Root CA" \
  -out "$CERT_DIR/ca.crt"

echo "=== Buoc 3: Tao khoa bi mat cho LDAP Server (ldap.key) ==="
openssl genrsa -out "$CERT_DIR/ldap.key" 2048

echo "=== Buoc 4: Tao yeu cau cap chung chi CSR cho LDAP Server (ldap.csr) ==="
openssl req -new \
  -key "$CERT_DIR/ldap.key" \
  -config "$SCRIPT_DIR/openssl-san.cnf" \
  -out "$CERT_DIR/ldap.csr"

echo "=== Buoc 5: Dung Root CA ky va cap chung chi cho LDAP Server (ldap.crt) ==="
openssl x509 -req \
  -in "$CERT_DIR/ldap.csr" \
  -CA "$CERT_DIR/ca.crt" \
  -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial \
  -out "$CERT_DIR/ldap.crt" \
  -days 365 -sha256 \
  -extensions v3_req \
  -extfile "$SCRIPT_DIR/openssl-san.cnf"

echo "=== Buoc 6: Kiem tra lai chung chi vua tao ==="
openssl verify -CAfile "$CERT_DIR/ca.crt" "$CERT_DIR/ldap.crt"

echo "Hoan thanh! Cac file chung chi da duoc luu trong: $CERT_DIR"
