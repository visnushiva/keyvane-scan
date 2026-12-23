# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems in keyvane-scan.

Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** on this repository. Include steps to reproduce and the version (`keyvane-scan version`).

We aim to acknowledge reports within 3 working days and to ship a fix or mitigation within 30 days, depending on severity. We will credit you in the release notes unless you prefer otherwise.

## Scope

In scope: the scanner itself, for example crashes or excessive resource use on crafted input, path traversal, or output that could mislead users about their risk.

Out of scope: weaknesses in the code being scanned. That is what the tool reports.
