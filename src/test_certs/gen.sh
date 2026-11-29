#!/bin/sh
# Generates the certificates for the TLS pinning tests (test-only keys).
# A StartOS-like chain (root -> intermediate -> leaf, root sent in the chain),
# a myNode-like self-signed leaf, a leaf for another name, and an attacker root
# with the same subject as the real one plus a leaf signed by it.
set -eu
cd "$(dirname "$0")"
DAYS=36500
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" 2>/dev/null; }
ca() { # name subject [issuer]
  key "$1"
  if [ $# -eq 2 ]; then
    openssl req -x509 -new -key "$1.key" -out "$1.pem" -days $DAYS -subj "$2" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
  else
    openssl req -new -key "$1.key" -subj "$2" -out "$1.csr"
    printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > ext
    openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -set_serial 0x$(openssl rand -hex 8) \
      -out "$1.pem" -days $DAYS -extfile ext 2>/dev/null
  fi
}
leaf() { # name san issuer
  key "$1"
  openssl req -new -key "$1.key" -subj "/CN=$1" -out "$1.csr"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$2" > ext
  openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -set_serial 0x$(openssl rand -hex 8) \
    -out "$1.pem" -days $DAYS -extfile ext 2>/dev/null
}
ca root "/CN=Test Local Root CA/O=Test"
ca intermediate "/CN=Test Local Intermediate CA/O=Test" root
leaf leaf "IP:127.0.0.1,DNS:localhost" intermediate
leaf other-name "DNS:other.example" intermediate
ca attacker-root "/CN=Test Local Root CA/O=Test"
leaf attacker-leaf "IP:127.0.0.1,DNS:localhost" attacker-root
# Self-signed end-entity without SAN, like myNode's Electrum certificate.
key self-signed
openssl req -x509 -new -key self-signed.key -out self-signed.pem -days $DAYS -subj "/CN=self-signed"
rm -f ./*.csr ext root.key intermediate.key attacker-root.key
for f in root intermediate leaf other-name attacker-root attacker-leaf self-signed; do
  printf '%-14s ' "$f"; openssl x509 -in "$f.pem" -noout -fingerprint -sha256
done
