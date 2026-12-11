#!/bin/bash
# TLS 1.3 handshake bytes on the wire (TLS records, loopback) for classical and
# post-quantum key exchange and certificate chains. OpenSSL s_server/s_client.
# Chain: root (trust anchor, not sent) -> intermediate -> leaf; server sends leaf + intermediate.
# No SCTs, no OCSP staple, no session tickets.
# MTLS=1 adds a client certificate (leaf + intermediate), as business-to-business
# links such as FIX-over-TLS sessions commonly require.
set -u
MTLS="${MTLS:-0}"
O="${OPENSSL:-openssl}"   # needs OpenSSL 3.5 or newer for ML-KEM, ML-DSA and SLH-DSA
CNF="$($O version -d | cut -d'"' -f2)/openssl.cnf"   # the installation's own base config
W="$(mktemp -d "${TMPDIR:-/tmp}/tls-bytes.XXXXXX")/work"
rm -rf "$W"; mkdir -p "$W"; cd "$W"

mkkey() { # name alg
  case "$2" in
    rsa2048)  $O genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" ;;
    p256)     $O genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" ;;
    *)        $O genpkey -quiet -algorithm "$2" -out "$1.key" ;;
  esac
}

cat > ext.cnf <<'EOF'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:desk1.example
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF

PORT=44330
printf "%-20s %-16s %8s %8s %8s %10s %10s\n" sig group c_write c_read total leaf_der inter_der
for SIG in p256 rsa2048 ED25519 ML-DSA-44 ML-DSA-65 SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f; do
  d="$SIG"; mkdir -p "$d"
  mkkey "$d/root" "$SIG"; mkkey "$d/inter" "$SIG"; mkkey "$d/leaf" "$SIG"
  $O req -new -x509 -key "$d/root.key" -subj "/C=US/O=Lab Root/CN=Lab Root CA" -days 3650 \
     -extensions ca -config <(cat "$CNF" 2>/dev/null || echo; cat ext.cnf) -out "$d/root.pem" 2>/dev/null \
  || $O req -new -x509 -key "$d/root.key" -subj "/C=US/O=Lab Root/CN=Lab Root CA" -days 3650 -addext "basicConstraints=critical,CA:TRUE" -out "$d/root.pem"
  $O req -new -key "$d/inter.key" -subj "/C=US/O=Lab CA/CN=Lab Intermediate CA 1" -out "$d/inter.csr"
  $O x509 -req -in "$d/inter.csr" -CA "$d/root.pem" -CAkey "$d/root.key" -CAcreateserial -days 1825 \
     -extfile ext.cnf -extensions ca -out "$d/inter.pem" 2>/dev/null
  $O req -new -key "$d/leaf.key" -subj "/CN=localhost" -out "$d/leaf.csr"
  $O x509 -req -in "$d/leaf.csr" -CA "$d/inter.pem" -CAkey "$d/inter.key" -CAcreateserial -days 90 \
     -extfile ext.cnf -extensions leaf -out "$d/leaf.pem" 2>/dev/null
  mkkey "$d/client" "$SIG"
  $O req -new -key "$d/client.key" -subj "/CN=desk1.example" -out "$d/client.csr"
  $O x509 -req -in "$d/client.csr" -CA "$d/inter.pem" -CAkey "$d/inter.key" -CAcreateserial -days 90 \
     -extfile ext.cnf -extensions client -out "$d/client.pem" 2>/dev/null
  SRV_EXTRA=(); CLI_EXTRA=()
  if [ "$MTLS" = 1 ]; then
    SRV_EXTRA=(-Verify 2 -CAfile "$d/root.pem" -verify_return_error)
    CLI_EXTRA=(-cert "$d/client.pem" -key "$d/client.key" -cert_chain "$d/inter.pem")
  fi
  LEAF=$($O x509 -in "$d/leaf.pem" -outform DER | wc -c | tr -d ' ')
  INTER=$($O x509 -in "$d/inter.pem" -outform DER | wc -c | tr -d ' ')
  for G in ${KEX_GROUPS:-X25519 X25519MLKEM768}; do
    PORT=$((PORT+1))
    $O s_server -accept 127.0.0.1:$PORT -cert "$d/leaf.pem" -key "$d/leaf.key" -cert_chain "$d/inter.pem" \
       -tls1_3 -groups "$G" -num_tickets 0 -quiet "${SRV_EXTRA[@]}" >/dev/null 2>"$d/server.$G.err" &
    SP=$!
    sleep 0.6
    OUT=$($O s_client -connect 127.0.0.1:$PORT -servername localhost -CAfile "$d/root.pem" \
          -tls1_3 -groups "$G" "${CLI_EXTRA[@]}" </dev/null 2>&1)
    kill $SP 2>/dev/null; wait $SP 2>/dev/null
    LINE=$(echo "$OUT" | grep "SSL handshake has read")
    R=$(echo "$LINE" | sed -E 's/.*read ([0-9]+) bytes.*/\1/')
    Wr=$(echo "$LINE" | sed -E 's/.*written ([0-9]+) bytes.*/\1/')
    V=$(echo "$OUT" | grep -c "Verify return code: 0 (ok)")
    printf "%-20s %-16s %8s %8s %8s %10s %10s  verify_ok=%s\n" "$SIG" "$G" "$Wr" "$R" "$((R+Wr))" "$LEAF" "$INTER" "$V"
    echo "$OUT" | grep -E "Negotiated TLS1.3 group|Peer signature type|Server Temp Key" | sed 's/^/    /'
  done
done
