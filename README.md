# lab-runs

Scripts and raw output behind the small measurements I publish on [ure.us](https://ure.us).
One folder per article. Larger studies have their own repositories.

URE is my lab for the security of AI infrastructure. Everything here ran on hardware I own, and each folder says which
machine and which software versions.

| Folder | Article | What it holds |
|---|---|---|
| [`pqc-cost-2026-12`](pqc-cost-2026-12/) | What Post-Quantum Cryptography Really Costs | `openssl speed` rates, TLS 1.3 handshake bytes for classical and post-quantum key exchange and certificates, a count of the connections and handshake bytes behind one page load of four large sites, and the arithmetic that scales it to a month of visits and to an office firewall |

## Using it

Each folder has its own README with the commands. The raw output of the runs an article
quotes is kept next to the scripts, so a figure can be checked without rerunning anything.

Found a mistake, or got a different number on your hardware? Open an issue.

## License

MIT. See [LICENSE](LICENSE).
