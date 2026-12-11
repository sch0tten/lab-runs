#!/bin/bash
# Single-core signing, verification and key-exchange rates from `openssl speed`.
# Prints the OpenSSL version and the processor, then the rows the article uses.
# Needs OpenSSL 3.5 or newer for ML-KEM, ML-DSA and SLH-DSA.
set -u
O="${OPENSSL:-openssl}"
S="${SECONDS_PER_TEST:-2}"

$O version
sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo

$O speed -seconds "$S" rsa2048 ecdsap256 ecdhx25519 ed25519 2>&1 \
  | grep -E "^ *(rsa|.*ecdsa|.*ecdh|.*EdDSA|.*bits|.*sign|.*op)" | tail -12
$O speed -seconds "$S" -kem-algorithms 2>&1 \
  | grep -E -i "keygens/s|ML-KEM-768|X25519MLKEM768|^ *X25519 "
$O speed -seconds "$S" -signature-algorithms 2>&1 \
  | grep -E -i "keygens/s|sign/s|ML-DSA-44|ML-DSA-65|SLH-DSA-SHA2-128s|SLH-DSA-SHA2-128f|ED25519 "
