# Contributing

Thanks for helping. The most useful contributions are:

- **New detection rules**, for languages, libraries or config formats not covered yet. See [docs/rules.md](docs/rules.md).
- **False positive or false negative reports.** Open an issue with a small code or config sample (no secrets).
- **Fixes and features** from the [roadmap](docs/roadmap.md).

## Development

You need Go 1.24 or later.

```sh
make test     # go vet + tests
make lint     # gofmt check
make build    # binary in ./bin
```

## Pull requests

- One change per pull request, with tests.
- `make test lint` must pass. CI runs the same checks.
- No third-party dependencies without discussion in an issue first. The tool is standard-library only on purpose.
- Never commit real keys, certificates or customer code. Tests generate what they need.

By contributing you agree your work is licensed under the Apache License 2.0.
