# keyvane-scan

**Find the cryptography that quantum computers will break, before someone else does.**

`keyvane-scan` is a free, open-source command-line tool that scans source code, configuration files, certificates and keys for quantum-vulnerable and already-broken cryptography. It produces an inventory you can act on: what is used, where, how risky it is, and what to replace it with under the NIST post-quantum standards.

It runs fully offline. Nothing leaves your machine, and reports never contain your source code: only the file, line, algorithm and rule.

## Why this matters

Large quantum computers will break RSA, elliptic-curve cryptography (ECDSA, ECDH, Ed25519) and Diffie-Hellman. Encrypted data captured today can be stored and decrypted later ("harvest now, decrypt later"). NIST published the first post-quantum standards in 2024 (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), and its transition guidance (NIST IR 8547, final since October 2026) deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035.

Every migration starts with the same question: **where is cryptography used in our systems?** This tool answers it.

## What it finds

| Where | What |
|---|---|
| Go, Java/Kotlin, Python, JavaScript/TypeScript, C# | RSA, ECDSA, ECDH, Ed25519, DSA, DH key generation, signing and key exchange; MD5, SHA-1, DES, 3DES, RC4 |
| nginx, Apache, OpenSSL, YAML, properties, TOML, XML configs | Old TLS/SSL versions, classical-only key exchange groups, weak cipher suites |
| `sshd_config` / `ssh_config` | Classical host keys and key exchange |
| `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub` | X.509 certificates (algorithm, key size, expiry, signature hash) and key files |

Each finding is rated:

- **broken**: insecure today, quantum or not (MD5, SHA-1 signatures, DES, RC4, TLS 1.0/1.1)
- **vulnerable**: broken by a quantum computer (RSA, ECC, DH, DSA)
- **weakened**: security reduced by quantum search; use larger sizes
- **safe**: post-quantum or adequately sized

## Install

```sh
go install github.com/visnushiva/keyvane-scan/cmd/keyvane-scan@latest
```

Or download a binary from the [releases page](https://github.com/visnushiva/keyvane-scan/releases).

## Use

```sh
keyvane-scan .                          # human-readable report
keyvane-scan -format json -o crypto.json .
keyvane-scan -format cbom -o cbom.json . # CycloneDX 1.6 Cryptography Bill of Materials
keyvane-scan -format sarif -o scan.sarif .  # GitHub code scanning
keyvane-scan -fail-on high .            # exit 1 if anything high is found (CI gate)
keyvane-scan -min-severity medium .
keyvane-scan -exclude third_party,examples .
keyvane-scan rules                      # list built-in rules
```

Example:

```
keyvane-scan: 7 files scanned, 16 findings
  broken      7
  vulnerable  9

SEVERITY  RISK        ALGORITHM           LOCATION         RULE
high      vulnerable  RSA/EC/DSA/DH       Payments.java:6  KV-JAVA-ASYM
high      broken      TLS 1.0/1.1, SSLv3  nginx.conf:3     KV-CFG-TLS-OLD
...
```

### In GitHub Actions

```yaml
- uses: actions/setup-go@v5
  with: { go-version: stable }
- run: go install github.com/visnushiva/keyvane-scan/cmd/keyvane-scan@latest
- run: keyvane-scan -format sarif -o keyvane.sarif .
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: keyvane.sarif }
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished (and nothing at or above `-fail-on`) |
| 1 | A finding at or above `-fail-on` was found |
| 2 | Usage or runtime error |

## Rules

Rules are plain data in [`internal/rules/rules.json`](internal/rules/rules.json): an ID, the algorithm, a regular expression, the languages it applies to, the risk, and the recommended replacement. You can pass your own file with `-rules my-rules.json`. See [docs/rules.md](docs/rules.md) for the format and how to contribute a rule.

## Limits

This is pattern matching, not a full program analysis. It will miss cryptography hidden behind wrappers and can flag code that only mentions an algorithm. It does not yet scan network endpoints, binaries or cloud key stores. See the [roadmap](docs/roadmap.md).

## Contributing

Issues and pull requests are welcome. New detection rules are the easiest place to start. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

`keyvane-scan` is maintained by the team building [Keyvane](https://github.com/visnushiva), a post-quantum readiness platform for regulated enterprises. The scanner is and will stay free and open source.
