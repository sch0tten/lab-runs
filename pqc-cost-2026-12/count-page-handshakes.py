#!/usr/bin/env python3
"""Open a web page once in a clean browser and count the connections it opens.

For every new connection the browser makes (TCP or QUIC, each with its own TLS
handshake) the script notes the host. It then asks each host for one handshake
with OpenSSL, once with X25519 and once with the hybrid X25519MLKEM768, reads how
many bytes that handshake took, and estimates what the same handshake would take
if every signature and public key in it were ML-DSA-44.

Run:  uv run --with playwright --with cryptography python3 count-page-handshakes.py \
          https://www.cnn.com/ https://www.nytimes.com/ > raw/page-handshakes.json

What it does not do: click consent banners, scroll, sign in or change the user
agent. It loads the page, waits for the load event and a fixed pause, and stops.
The estimate is arithmetic, not a measurement: no public site serves post-quantum
certificates today.
"""
import json
import os
import re
import subprocess
import sys
from collections import Counter
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright

OPENSSL = os.environ.get("OPENSSL", "openssl")
PAUSE_MS = int(os.environ.get("PAUSE_MS", "10000"))

# FIPS 204, ML-DSA-44
PQ_SIG = 2420
PQ_SPKI = 1312 + 22  # public key plus its SubjectPublicKeyInfo wrapper
SCT_SIG = 71         # a certificate transparency log signs with ECDSA P-256


def load(url):
    """Return (title, hosts of new connections, request count) for one cold load."""
    new_conn, n_req = [], 0
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_context().new_page()

        def finished(req):
            nonlocal n_req
            n_req += 1
            t = req.timing
            if t and t.get("connectStart", -1) >= 0:
                u = urlparse(req.url)
                if u.scheme == "https":
                    new_conn.append(u.hostname)

        page.on("requestfinished", finished)
        page.goto(url, wait_until="load", timeout=90000)
        page.wait_for_timeout(PAUSE_MS)
        title = page.title()
        browser.close()
    return title, new_conn, n_req


def handshake(host, group):
    """One handshake with OpenSSL. Returns bytes read/written and the chain, or None."""
    try:
        out = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"{host}:443", "-servername", host,
             "-groups", group, "-showcerts", "-status"],
            input=b"", capture_output=True, timeout=20).stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return None
    m = re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", out)
    if not m or "-----BEGIN CERTIFICATE-----" not in out:
        return None
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    proto = re.search(r"New, (\S+),", out)
    neg = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    return {
        "read": int(m.group(1)), "written": int(m.group(2)),
        "protocol": proto.group(1) if proto else "",
        "group": neg.group(1) if neg else "",
        "ocsp_staple": "OCSP Response Status: successful" in out,
        "pems": pems,
    }


def pq_delta(h):
    """Extra bytes if every signature and public key in this handshake were ML-DSA-44."""
    certs = [x509.load_pem_x509_certificate(p.encode()) for p in h["pems"]]
    delta, sigs = 0, 0
    for c in certs:
        spki = len(c.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        delta += (PQ_SIG - len(c.signature)) + (PQ_SPKI - spki)
        sigs += 1
    leaf = certs[0]
    try:
        scts = leaf.extensions.get_extension_for_class(
            x509.PrecertificateSignedCertificateTimestamps).value
        delta += len(scts) * (PQ_SIG - SCT_SIG)
        sigs += len(scts)
    except x509.ExtensionNotFound:
        pass
    # CertificateVerify: one signature with the leaf's key
    leaf_key_bits = leaf.public_key().key_size
    old_cv = 71 if leaf_key_bits <= 256 else (103 if leaf_key_bits == 384 else leaf_key_bits // 8)
    delta += PQ_SIG - old_cv
    sigs += 1
    if h["ocsp_staple"]:
        delta += PQ_SIG - 256
        sigs += 1
    return delta, sigs, len(certs)


def main(urls):
    report, cache = [], {}
    for url in urls:
        title, conns, n_req = load(url)
        per_host = Counter(conns)
        rows, missing = [], []
        for host, n in per_host.most_common():
            if host not in cache:
                classical = handshake(host, "X25519")
                hybrid = handshake(host, "X25519MLKEM768:X25519")
                if classical:
                    d, sigs, n_certs = pq_delta(classical)
                    cache[host] = {
                        "x25519_bytes": classical["read"] + classical["written"],
                        "hybrid_bytes": (hybrid["read"] + hybrid["written"]) if hybrid else None,
                        "hybrid_group": hybrid["group"] if hybrid else "",
                        "protocol": classical["protocol"],
                        "certs_sent": n_certs, "signatures": sigs,
                        "pq_cert_extra_bytes": d,
                    }
                else:
                    cache[host] = None
            if cache[host]:
                rows.append({"host": host, "connections": n, **cache[host]})
            else:
                missing.append({"host": host, "connections": n})
        report.append({
            "url": url, "title": title, "requests": n_req,
            "connections": len(conns), "hosts": len(per_host),
            "measured": rows, "not_measured": missing,
        })
        print(f"{url}: {len(conns)} connections to {len(per_host)} hosts, "
              f"{n_req} requests", file=sys.stderr)
    json.dump(report, sys.stdout, indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
