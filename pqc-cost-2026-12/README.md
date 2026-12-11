# What post-quantum cryptography really costs: the runs

Scripts and raw output behind the measured figures in
[What Post-Quantum Cryptography Really Costs](https://ure.us/articles/what-post-quantum-cryptography-really-costs/).

Everything here ran on one machine: Apple M5 Ultra, macOS 27, OpenSSL 4.1.1 from Homebrew,
client and server on loopback. These are illustrative numbers from plain software on a
desktop processor. They are not measurements of TPMs, smart cards, hardware security
modules or TLS-inspecting firewalls.

## What is here

| File | What it does | Figures in the article |
|---|---|---|
| `speed.sh` | `openssl speed` for signing, verification and key exchange, one core | Signatures per second chart; ML-KEM-768 and X25519 rates |
| `measure-tls-handshake-bytes.sh` | Builds a root, an intermediate and a leaf for each signature algorithm, runs one TLS 1.3 handshake per key-exchange group and counts the bytes each side wrote | Bytes to open one TLS 1.3 connection chart |
| `measure-tls-handshake-cpu.sh` | Runs full TLS 1.3 handshakes for ten seconds per certificate type, the client verifying the chain, and reports handshakes per second and the processor time each one costs on both sides | The processor time per handshake in the text; the scaling of the firewall projection |
| `sign-latency.c` | Times 50,000 signatures one by one per algorithm and prints the mean and the percentiles | How long one signature takes chart |
| `count-page-handshakes.py` | Opens a page once in a clean Chromium, counts the new connections, asks each host for one handshake with OpenSSL (X25519, then the hybrid) and estimates the same handshake with ML-DSA-44 signatures and keys | Connections per front page chart; handshake bytes to open amazon.com chart |
| `derive-published-figures.py` | Arithmetic only: the ML-DSA-65 estimate, amazon.com's handshakes per second and per month, people per location from Census counts, and the firewall sizing | Amazon's handshake data in one month chart; the small business and large enterprise firewall charts; the per-second figures in the text |
| `inputs/published-figures.json` | The figures published by others that the arithmetic uses (visits, Census counts, firewall datasheets, list prices), each with the page it was read on, and my two assumptions | |
| `raw/` | The output of the runs the article quotes | |

## Run it

OpenSSL 3.5 or newer is needed for ML-KEM, ML-DSA and SLH-DSA.

```bash
OPENSSL=/opt/homebrew/bin/openssl ./speed.sh
OPENSSL=/opt/homebrew/bin/openssl ./measure-tls-handshake-bytes.sh
OPENSSL=/opt/homebrew/bin/openssl KEX_GROUPS="X25519 X25519MLKEM768 MLKEM768" ./measure-tls-handshake-bytes.sh
OPENSSL=/opt/homebrew/bin/openssl uv run --with playwright --with cryptography \
  python3 count-page-handshakes.py https://www.amazon.com/ https://www.espn.com/ > page-handshakes.json
python3 derive-published-figures.py
OPENSSL=/opt/homebrew/bin/openssl ./measure-tls-handshake-cpu.sh
PREFIX="$(brew --prefix openssl)"; cc -O2 sign-latency.c -I"$PREFIX/include" -L"$PREFIX/lib" -lcrypto -o sign-latency && ./sign-latency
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

## The derived figures

`derive-published-figures.py` measures nothing. It multiplies the page-load run by
figures other people published, and `raw/derived-figures.txt` is its output.

- The ML-DSA-65 estimate adds 889 bytes for every signature and 640 for every public key
  to the ML-DSA-44 estimate, using the counts stored in the page-load run.
- The monthly totals take Similarweb's estimate of visits from the United States and
  assume one cold front page per visit. A returning browser resumes its sessions and a
  visit is usually more than one page, so read them as an order of magnitude.
- People per location is employment divided by establishments in the Census Bureau's
  2022 Statistics of U.S. Businesses, for firms under 500 employees and for the rest.
- The firewall sizing uses the inspection rate on Fortinet's datasheets and a reseller's
  published list prices, the appliance and one year of subscription separately. The
  yearly cost is the appliance spread over three years plus one year of subscription.
- The "next box" scales the datasheet's inspection rate by the processor time of one
  full handshake, both sides, in `raw/tls-handshake-cpu-raw.txt`: ECDSA P-256
  certificates today against ML-DSA-44 and ML-DSA-65, all with the hybrid key exchange.
  It is a floor. The measurement is plain software on a desktop core, and a firewall
  runs the classical algorithms in dedicated chips that do not run ML-DSA. No vendor
  has published an inspection rate with post-quantum certificates.

## The processor-time runs

- `measure-tls-handshake-cpu.sh` counts user plus system time of the client
  (`/usr/bin/time`) and of the server (`ps`), so loopback and socket work is in it.
  One handshake there is one server-side and one client-side handshake, which is what
  an inspecting proxy performs for every connection.
- Against RSA-2048 certificates the ML-DSA-44 handshake costs the same processor time.
  The article's comparison is against ECDSA P-256, the cheapest chain in use today.
- `sign-latency.c` shows the spread that `openssl speed` averages away. ML-DSA signing
  retries until a candidate signature passes its checks, so its time varies from one
  signature to the next; the elliptic-curve signatures do not.
