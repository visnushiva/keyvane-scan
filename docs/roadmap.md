# Roadmap

- [x] Source rules: Go, Java/Kotlin, Python, JavaScript/TypeScript, C#
- [x] Config rules: TLS versions, cipher suites, key exchange groups, SSH
- [x] Certificates and key files (algorithm, size, expiry, signature hash)
- [x] Text, JSON, SARIF and CycloneDX 1.6 CBOM output
- [ ] More languages: C/C++ (OpenSSL), Rust, PHP, Ruby, Swift
- [ ] Live TLS endpoint scan (`keyvane-scan tls host:443`): protocol, groups, certificate chain
- [ ] Java keystores (JKS/PKCS#12) and container images
- [ ] Dependency check: crypto libraries and versions that support ML-KEM/ML-DSA
- [ ] Inline suppression comments (`keyvane:ignore`)
- [ ] Baseline file to report only new findings in CI
