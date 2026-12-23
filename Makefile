VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test test-race lint scan-self clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/keyvane-scan ./cmd/keyvane-scan

test:
	go vet ./...
	go test ./...

test-race:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l $$(git ls-files '*.go' | grep -v '^testdata/'))" || (gofmt -l . && exit 1)

scan-self: build
	./bin/keyvane-scan -exclude testdata .

clean:
	rm -rf bin dist
