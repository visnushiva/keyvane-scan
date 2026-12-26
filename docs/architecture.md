# Architecture

```
cmd/keyvane-scan     command line: flags, exit codes
internal/rules       rule format, embedded rules.json, compilation
internal/scan        directory walk, text matching, certificate and key parsing
internal/report      text, JSON, SARIF 2.1.0 and CycloneDX 1.6 CBOM output
internal/finding     the Finding type shared by everything above
testdata/            sample files the tests scan
```

Flow: `main` loads the rules → `scan.Run` walks the tree (skipping `.git`, `node_modules`, `vendor` and similar, and files over 2 MiB) → each text file is matched line by line against the rules for its extension; certificate and key files are parsed with `crypto/x509` → findings are sorted by severity → `report.Write` renders them.

Design choices:

- **Standard library only.** No third-party dependencies, so the tool is easy to audit and to run in locked-down environments.
- **Offline.** No network calls of any kind.
- **No source text in reports.** Findings hold the file, line, algorithm and rule, never the matched line. Tests plant marker strings and fail if any output format contains them.
- **Rules as data.** Detection logic can be reviewed and extended without changing Go code.
- **Standard outputs.** SARIF for code-scanning tools, CycloneDX CBOM for asset inventories.
