# Changelog

## Unreleased

## 0.1.0 - 2026-12-26

- **Security:** reports no longer include source code. JSON output from earlier builds had a `snippet` field with the matched line, which could contain secrets. If you shared JSON reports made before this version, check them for secrets.
- Built with a supported Go release (1.26).

- First version: source rules for Go, Java/Kotlin, Python, JavaScript/TypeScript and C#; config rules for TLS, cipher suites, key exchange and SSH; certificate and key file analysis; text, JSON, SARIF and CycloneDX 1.6 CBOM output; `-fail-on` for CI.
