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
| `measure-tls-handshake-bytes.sh` with `MTLS=1` | The same with a certificate on the client too | Trading desk chart, session rows |
| `fix-messages.py` | Builds a FIX 4.4 limit order, its acknowledgement and its fill, and prints their lengths | Trading desk chart, order row; the 54.5 ms round trip |
| `raw/` | The output of the runs the article quotes | |

## Run it

OpenSSL 3.5 or newer is needed for ML-KEM, ML-DSA and SLH-DSA.

```bash
OPENSSL=/opt/homebrew/bin/openssl ./speed.sh
OPENSSL=/opt/homebrew/bin/openssl ./measure-tls-handshake-bytes.sh
OPENSSL=/opt/homebrew/bin/openssl MTLS=1 ./measure-tls-handshake-bytes.sh
OPENSSL=/opt/homebrew/bin/openssl KEX_GROUPS="X25519 X25519MLKEM768 MLKEM768" ./measure-tls-handshake-bytes.sh
python3 fix-messages.py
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
  not kept. The identifiers in the FIX messages are made up.
