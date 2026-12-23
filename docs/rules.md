# Writing rules

Rules live in `internal/rules/rules.json` and are embedded in the binary at build time. A rule file is a JSON array of objects:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique ID, `KV-<AREA>-<NAME>`, e.g. `KV-GO-RSA` |
| `algorithm` | yes | What is detected, as shown in reports |
| `primitive` | yes | `signature`, `key-exchange`, `encryption`, `hash`, `mac`, `protocol` (or combinations with `/`) |
| `risk` | yes | `broken`, `vulnerable`, `weakened` or `safe` |
| `severity` | yes | `high`, `medium`, `low` or `info` |
| `kind` | yes | `source` or `config` |
| `languages` | yes | File extensions (`.go`) or exact file names (`sshd_config`); `*` for every text file |
| `pattern` | yes | Go regular expression ([RE2 syntax](https://github.com/google/re2/wiki/Syntax)), matched line by line |
| `replacement` | yes | What to use instead, in plain words |
| `references` | no | Standards that back the rule |

Certificates and key files are handled in code (`internal/scan/pem.go`), not by rules.

## Adding a rule

1. Add the rule to `rules.json`.
2. Add a sample file to `testdata/src/` that should match, and make sure files that use safe algorithms do not.
3. Add the expected hit to `TestScanSourceAndConfig` in `internal/scan/scan_test.go`.
4. Run `make test`.

Keep patterns specific: match the API call or config key, not the bare algorithm name, so comments and documentation do not produce noise.
