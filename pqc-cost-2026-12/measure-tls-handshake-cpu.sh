#!/bin/bash
# Full TLS 1.3 handshakes per second, and the processor time each one costs, for
# classical and post-quantum certificate chains. OpenSSL s_server and s_time on
# loopback, one process each, new connection every time, no session reuse.
# client_us and server_us are user plus system processor time per handshake, in microseconds.
# The client verifies the chain (leaf, intermediate, root as trust anchor).
# One handshake here is one server-side handshake plus one client-side handshake,
# which is what a TLS-inspecting proxy performs for every connection it lets through.
set -u
O="${OPENSSL:-openssl}"          # needs OpenSSL 3.5 or newer
SECS="${SECS:-10}"
W="$(mktemp -d "${TMPDIR:-/tmp}/tls-cpu.XXXXXX")"; cd "$W"

mkkey() { # name alg
  case "$2" in
    rsa2048)  $O genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" ;;
    p256)     $O genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" ;;
    *)        $O genpkey -quiet -algorithm "$2" -out "$1.key" ;;
  esac
}
cat > ext.cnf <<'CNF'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
CNF
conf() { # group -> a client config that offers only that key-exchange group
  printf 'openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = sd\n[sd]\nGroups = %s\n' "$1" > "client.$1.cnf"
}
cpu() { # pid -> processor seconds used so far
  ps -o time= -p "$1" | awk -F'[:.]' '{ n=NF; print ($(n-2)*60) + $(n-1) + $n/100 + (n>3 ? $(n-3)*3600 : 0) }'
}

PORT=44400
printf "%-10s %-16s %10s %12s %12s %12s %12s\n" certs group handshakes per_second client_us server_us both_us
for RUN in "p256 X25519" "p256 X25519MLKEM768" "rsa2048 X25519MLKEM768" "ML-DSA-44 X25519MLKEM768" "ML-DSA-65 X25519MLKEM768"; do
  set -- $RUN; SIG=$1; G=$2; d="$SIG"
  if [ ! -d "$d" ]; then
    mkdir -p "$d"
    mkkey "$d/root" "$SIG"; mkkey "$d/inter" "$SIG"; mkkey "$d/leaf" "$SIG"
    $O req -new -x509 -key "$d/root.key" -subj "/CN=Lab Root CA" -days 3650 -addext "basicConstraints=critical,CA:TRUE" -out "$d/root.pem"
    $O req -new -key "$d/inter.key" -subj "/CN=Lab Intermediate CA 1" -out "$d/inter.csr"
    $O x509 -req -in "$d/inter.csr" -CA "$d/root.pem" -CAkey "$d/root.key" -CAcreateserial -days 1825 -extfile ext.cnf -extensions ca -out "$d/inter.pem" 2>/dev/null
    $O req -new -key "$d/leaf.key" -subj "/CN=localhost" -out "$d/leaf.csr"
    $O x509 -req -in "$d/leaf.csr" -CA "$d/inter.pem" -CAkey "$d/inter.key" -CAcreateserial -days 90 -extfile ext.cnf -extensions leaf -out "$d/leaf.pem" 2>/dev/null
  fi
  conf "$G"; PORT=$((PORT+1))
  $O s_server -accept 127.0.0.1:$PORT -cert "$d/leaf.pem" -key "$d/leaf.key" -cert_chain "$d/inter.pem" \
     -tls1_3 -groups "$G" -num_tickets 0 -quiet >/dev/null 2>&1 &
  SP=$!; sleep 0.6
  S0=$(cpu $SP)
  OUT=$( { OPENSSL_CONF="$W/client.$G.cnf" /usr/bin/time -p $O s_time -connect 127.0.0.1:$PORT -new -tls1_3 -verify 2 -CAfile "$d/root.pem" -time "$SECS"; } 2>&1)
  S1=$(cpu $SP)
  kill $SP 2>/dev/null; wait $SP 2>/dev/null
  # s_time prints the count; /usr/bin/time prints the client's wall clock, user and system seconds
  N=$(echo "$OUT" | sed -nE 's/^([0-9]+) connections in ([0-9.]+)s;.*/\1/p')
  REAL=$(echo "$OUT" | awk '$1=="real"{print $2}'); CU=$(echo "$OUT" | awk '$1=="user"{print $2}'); CS=$(echo "$OUT" | awk '$1=="sys"{print $2}')
  awk -v sig="$SIG" -v g="$G" -v n="$N" -v cu="$CU" -v cs="$CS" -v real="$REAL" -v s0="$S0" -v s1="$S1" 'BEGIN {
    c = (cu + cs) / n * 1e6; s = (s1 - s0) / n * 1e6
    printf "%-10s %-16s %10d %12.0f %12.0f %12.0f %12.0f\n", sig, g, n, n / real, c, s, c + s }'
  echo "$OUT" | grep -E "connections in|^real|^user|^sys" | tr '\n' ' ' | sed 's/^/    /'; echo
done
