#!/usr/bin/env python3
"""Reproduce the article's derived figures: the ML-DSA-65 estimate, the monthly
totals for amazon.com and the firewall sizing. Everything here is arithmetic on
raw/page-handshakes-raw.json and inputs/published-figures.json; nothing is measured.

    python3 derive-published-figures.py > raw/derived-figures.txt
"""
import json
import pathlib

HERE = pathlib.Path(__file__).parent
pages = json.loads((HERE / "raw/page-handshakes-raw.json").read_text())
pub = json.loads((HERE / "inputs/published-figures.json").read_text())

# FIPS 204 sizes in bytes: (signature, public key)
MLDSA44 = (2420, 1312)
MLDSA65 = (3309, 1952)


def page_totals(site):
    """Handshake bytes for every connection of one page load. Hosts that could not
    be measured count at the average of the measured ones."""
    m = site["measured"]
    measured = sum(h["connections"] for h in m)
    scale = site["connections"] / measured
    today = lambda h: h["hybrid_bytes"] or h["x25519_bytes"]  # no hybrid offered: classical
    x = sum(h["x25519_bytes"] * h["connections"] for h in m)
    hy = sum(today(h) * h["connections"] for h in m)
    p44 = sum((today(h) + h["pq_cert_extra_bytes"]) * h["connections"] for h in m)
    step_sig, step_key = MLDSA65[0] - MLDSA44[0], MLDSA65[1] - MLDSA44[1]
    p65 = sum((today(h) + h["pq_cert_extra_bytes"]
               + h["signatures"] * step_sig + h["certs_sent"] * step_key) * h["connections"] for h in m)
    return {k: v * scale for k, v in (("x25519", x), ("today", hy), ("mldsa44", p44), ("mldsa65", p65))}


print("== Handshake bytes to open one front page (all connections)")
for site in pages:
    t = page_totals(site)
    print(f"{site['url']:28} connections {site['connections']:3}  hosts {site['hosts']:3}  "
          f"X25519 {t['x25519']:>9,.0f}  today {t['today']:>9,.0f}  "
          f"ML-DSA-44 {t['mldsa44']:>9,.0f}  ML-DSA-65 {t['mldsa65']:>9,.0f}  "
          f"(x{t['mldsa44'] / t['today']:.2f} and x{t['mldsa65'] / t['today']:.2f} of today)")

amazon = next(s for s in pages if "amazon.com" in s["url"])
t = page_totals(amazon)
v = pub["visits"]
seconds = v["days"] * 86400
visits = v["amazon.com"] * pub["assumptions"]["cold_front_pages_per_visit"]
print(f"\n== amazon.com at {v['amazon.com']:,} visits in {v['days']} days, one cold front page per visit")
print(f"pages per second       {visits / seconds:>10,.0f}")
print(f"handshakes per second  {visits / seconds * amazon['connections']:>10,.0f}")
for name, key in (("today", "today"), ("ML-DSA-44", "mldsa44"), ("ML-DSA-65", "mldsa65")):
    month = t[key] * visits
    print(f"{name:10} {month / 1e12:>8,.0f} TB a month   {month * 8 / seconds / 1e9:>6.1f} Gb/s on average")

c = pub["census_susb_2022"]
small, total = c["under_500"], c["total"]
large = {k: total[k] - small[k] for k in total}
print("\n== Census SUSB 2022: people per location")
print(f"firms under 500 employees   {small['employment'] / small['establishments']:.1f} per location")
print(f"firms of 500 or more        {large['employment'] / large['establishments']:.1f} per location, "
      f"{large['establishments'] / large['firms']:.1f} locations per firm ({large['firms']:,} firms)")

# processor microseconds for one full handshake, both sides, per certificate type
cpu = {}
for line in (HERE / "raw/tls-handshake-cpu-raw.txt").read_text().splitlines():
    f = line.split()
    if len(f) == 7 and f[1] == "X25519MLKEM768":
        cpu[f[0]] = float(f[6])
print("\n== Processor time for one full handshake, hybrid key exchange (measured)")
for k, v in cpu.items():
    print(f"{k:>10}  {v:5.0f} us   x{v / cpu['p256']:.2f} of ECDSA P-256   x{v / cpu['rsa2048']:.2f} of RSA-2048")

models = pub["fortigate"]["models"]
by = {m["model"]: m for m in models}
price = pub["list_prices_usd"]
hw, sub = price["hardware"], price["subscription_per_year"]
years = pub["assumptions"]["hardware_depreciation_years"]
conns = amazon["connections"]
locations = round(large["establishments"] / large["firms"])
print(f"\n== FortiGate inspection rate, with one amazon.com front page = {conns} connections")
print(f"{'':>5}  {'forwards/s':>10}  {'inspects/s':>10}  {'pages/s':>8}  {'ML-DSA-44':>10}  {'ML-DSA-65':>10}")
for m in models:
    r = m["inspected_per_s"]
    print(f"{m['model']:>5}  {m['new_sessions_per_s']:>10,}  {r:>10,}  {r / conns:>8.1f}  "
          f"{r * cpu['p256'] / cpu['ML-DSA-44']:>10,.0f}  {r * cpu['p256'] / cpu['ML-DSA-65']:>10,.0f}")
for alg in ("ML-DSA-44", "ML-DSA-65"):
    factor = cpu["p256"] / cpu[alg]
    print(f"\n== Next box with {alg} certificates: inspection rate x{factor:.3f} (measured handshake cost, a floor)")
    for label, key, people, n in (
            ("under 500", "under_500", small["employment"] / small["establishments"], 1),
            ("500 or more", "500_or_more", large["employment"] / large["establishments"], locations)):
        now = by[pub["assumptions"]["model_today"][key]]["model"]
        need = by[now]["inspected_per_s"]
        nxt = next(m["model"] for m in models if m["inspected_per_s"] * factor >= need)
        cost = lambda m: n * (hw[m] / years + sub[m])
        print(f"firm of {label} employees: {n} location(s) of {people:.0f} people, {now} -> {nxt}")
        print(f"  hardware, once      ${n * hw[now]:>10,.0f} -> ${n * hw[nxt]:>10,.0f}")
        print(f"  subscription, year  ${n * sub[now]:>10,.0f} -> ${n * sub[nxt]:>10,.0f}")
        print(f"  cost per year       ${cost(now):>10,.0f} -> ${cost(nxt):>10,.0f}  (x{cost(nxt) / cost(now):.2f}; "
              f"hardware over {years} years plus the subscription)")
