# What post-quantum cryptography really costs: the runs

Scripts and raw output behind the measured figures in
[What Post-Quantum Cryptography Really Costs](https://ure.us/articles/what-post-quantum-cryptography-really-costs/).

Everything here ran on one machine: Apple M5 Ultra, macOS 27, OpenSSL 4.1.1 from Homebrew,
client and server on loopback. These are illustrative numbers from plain software on a
desktop processor. They say nothing about TPMs, smart cards, hardware security modules
or TLS-inspecting firewalls.

## What is here

| File | What it does | Figures in the article |
|---|---|---|
| `speed.sh` | `openssl speed` for signing, verification and key exchange, one core | Signatures per second chart; ML-KEM-768 and X25519 rates |
| `measure-tls-handshake-bytes.sh` | Builds a root, an intermediate and a leaf for each signature algorithm, runs one TLS 1.3 handshake per key-exchange group and counts the bytes each side wrote | Bytes to open one TLS 1.3 connection chart |
| `count-page-handshakes.py` | Opens a page once in a clean Chromium, counts the new connections, asks each host for one handshake with OpenSSL (X25519, then the hybrid) and estimates the same handshake with ML-DSA-44 signatures and keys | Connections per front page chart; handshake bytes to open cnn.com chart |
| `raw/` | The output of the runs the article quotes | |

## Run it

OpenSSL 3.5 or newer is needed for ML-KEM, ML-DSA and SLH-DSA.

```bash
OPENSSL=/opt/homebrew/bin/openssl ./speed.sh
OPENSSL=/opt/homebrew/bin/openssl ./measure-tls-handshake-bytes.sh
OPENSSL=/opt/homebrew/bin/openssl KEX_GROUPS="X25519 X25519MLKEM768 MLKEM768" ./measure-tls-handshake-bytes.sh
OPENSSL=/opt/homebrew/bin/openssl uv run --with playwright --with cryptography \
  python3 count-page-handshakes.py https://www.cnn.com/ https://www.espn.com/ > page-handshakes.json
```

## Reading the output

- `c_write` is what the client sent and `c_read` what the server sent, in bytes of TLS
  records. `total` is the two added.
- The chains are a leaf and one intermediate. There are no certificate transparency
  proofs, no OCSP staple and no session tickets, so a public website sends more.
- Rows with ECDSA or RSA certificates move by a byte or two between runs, because the
  encoded length of those signatures varies. The post-quantum rows are identical on
  every run.
- `openssl speed` rates move a few percent between runs. The article quotes the run in
  `raw/openssl-speed-raw.txt`.
- The keys and certificates are generated in a temporary directory on every run and are
  not kept.
- `MTLS=1 ./measure-tls-handshake-bytes.sh` adds a certificate on the client too. The
  article does not use it.

## The page-load test

- One cold load per site: empty cache, no clicks, no scrolling, no consent banner
  answered, the browser's own user agent. It waits for the load event and ten more
  seconds. The number of connections changes a little from one load to the next.
- `raw/page-handshakes-raw.json` is the run of 11 December 2026. nytimes.com is in it
  and not in the article: it answered the automated browser with a challenge page, so
  its five connections say nothing about the real front page.
- `x25519_bytes` and `hybrid_bytes` are what OpenSSL read and wrote for one handshake
  with that host. A browser sends a larger first message and asks for compressed
  certificates, so its own figures differ.
- `pq_cert_extra_bytes` is arithmetic, not a measurement. It replaces every signature in
  the handshake (each certificate sent, each transparency timestamp, the handshake
  signature, a revocation staple if there is one) with a 2,420-byte ML-DSA-44 signature
  and every public key with a 1,312-byte one. No public site serves such a certificate
  today.
