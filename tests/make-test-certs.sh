#!/bin/sh
# Generate a throwaway test PKI for the cl-pnet-base-libs test suites.
#
# Usage: tests/make-test-certs.sh
# Output: build/test-certs/ (or $CL_PNET_TEST_CERTS when set).
#
# Certificates are generated on demand and never committed. The tests depend
# on the certificate properties (names, SANs, chains) rather than exact bytes.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT="${CL_PNET_TEST_CERTS:-$ROOT/build/test-certs}"
case "$OUT" in
  /*|[A-Za-z]:/*|[A-Za-z]:\\*) ;;
  *) OUT="$(pwd)/$OUT" ;;
esac

command -v openssl >/dev/null 2>&1 || {
  echo "make-test-certs: openssl is required to generate test certificates" >&2
  exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/cl-pnet-test-certs.XXXXXX")
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

cat > "$WORK/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF

cat > "$WORK/intermediate.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:1
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF

cat > "$WORK/client.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=DNS:test-client
EOF

cat > "$WORK/localhost-server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

cat > "$WORK/localhost-leaf.ext" <<'EOF'
basicConstraints=CA:FALSE
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
EOF

cat > "$WORK/big-server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:big.test
EOF

cd "$WORK"

# Self-signed server and SNI certificates.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout "$OUT/server-key.pem" -out "$OUT/server-cert.pem" \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" \
  -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout "$OUT/sni-a-key.pem" -out "$OUT/sni-a-cert.pem" \
  -subj "/CN=a.example" \
  -addext "subjectAltName=DNS:a.example" \
  -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout "$OUT/sni-b-key.pem" -out "$OUT/sni-b-cert.pem" \
  -subj "/CN=b.example" \
  -addext "subjectAltName=DNS:b.example" \
  -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

# Client CA and client certificate for mutual TLS.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout "$OUT/test-client-ca-key.pem" -out "$OUT/test-client-ca-cert.pem" \
  -subj "/CN=PESEKEY Test Client CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT/test-client-key.pem" -out client.csr \
  -subj "/CN=test-client" >/dev/null 2>&1
openssl x509 -req -in client.csr \
  -CA "$OUT/test-client-ca-cert.pem" -CAkey "$OUT/test-client-ca-key.pem" \
  -CAcreateserial -out "$OUT/test-client-cert.pem" -days 3650 \
  -extfile client.ext >/dev/null 2>&1

# Test CA and a signed localhost leaf (parser/chaining tests).
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout test-ca-key.pem -out "$OUT/test-ca-cert.pem" \
  -subj "/CN=Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout test-ca-leaf-key.pem -out test-ca-leaf.csr \
  -subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in test-ca-leaf.csr \
  -CA "$OUT/test-ca-cert.pem" -CAkey test-ca-key.pem \
  -CAcreateserial -out "$OUT/test-ca-signed-cert.pem" -days 3650 \
  -extfile localhost-leaf.ext >/dev/null 2>&1

# Three-certificate chain: root -> intermediate -> localhost leaf.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout chain-root-key.pem -out "$OUT/quic-chain-root.pem" \
  -subj "/CN=Pesekey QUIC Test Root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout chain-int-key.pem -out chain-int.csr \
  -subj "/CN=Pesekey QUIC Test Intermediate" >/dev/null 2>&1
openssl x509 -req -in chain-int.csr \
  -CA "$OUT/quic-chain-root.pem" -CAkey chain-root-key.pem \
  -CAcreateserial -out chain-int.pem -days 3650 \
  -extfile intermediate.ext >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT/quic-chain-key.pem" -out chain-leaf.csr \
  -subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in chain-leaf.csr \
  -CA chain-int.pem -CAkey chain-int-key.pem \
  -CAcreateserial -out chain-leaf.pem -days 3650 \
  -extfile localhost-server.ext >/dev/null 2>&1
cat chain-leaf.pem chain-int.pem > "$OUT/quic-chain-cert.pem"

# Four-certificate chain: root -> two intermediates -> big.test leaf.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout big-root-key.pem -out "$OUT/quic-bigchain-root.pem" \
  -subj "/CN=Pesekey Big Chain Root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout big-int1-key.pem -out big-int1.csr \
  -subj "/CN=Pesekey Big Chain Intermediate 1" >/dev/null 2>&1
openssl x509 -req -in big-int1.csr \
  -CA "$OUT/quic-bigchain-root.pem" -CAkey big-root-key.pem \
  -CAcreateserial -out big-int1.pem -days 3650 \
  -extfile intermediate.ext >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout big-int2-key.pem -out big-int2.csr \
  -subj "/CN=Pesekey Big Chain Intermediate 2" >/dev/null 2>&1
openssl x509 -req -in big-int2.csr \
  -CA big-int1.pem -CAkey big-int1-key.pem \
  -CAcreateserial -out big-int2.pem -days 3650 \
  -extfile intermediate.ext >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT/quic-bigchain-key.pem" -out big-leaf.csr \
  -subj "/CN=big.test" >/dev/null 2>&1
openssl x509 -req -in big-leaf.csr \
  -CA big-int2.pem -CAkey big-int2-key.pem \
  -CAcreateserial -out big-leaf.pem -days 3650 \
  -extfile big-server.ext >/dev/null 2>&1
cat big-leaf.pem big-int2.pem big-int1.pem "$OUT/quic-bigchain-root.pem" \
  > "$OUT/quic-bigchain-cert.pem"

rm -f "$OUT"/*.srl
echo "test certificates written to $OUT"
