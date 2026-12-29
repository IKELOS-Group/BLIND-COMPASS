BIN_DIR ?= bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test race e2e web clean asn-data

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/blind-compassd ./cmd/blind-compassd
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/blind-compassctl ./cmd/blind-compassctl

test:
	CGO_ENABLED=0 go test ./...

race:
	CGO_ENABLED=1 go test -race ./...

e2e:
	CGO_ENABLED=1 go test -race -count=1 ./internal/e2etest/...

web:
	cd web && npm ci && npm run build

clean:
	rm -rf $(BIN_DIR)

# Set ASN_INPUT to use a local snapshot. ASN_DATE overrides its gzip timestamp.
export ASN_INPUT ASN_DATE
asn-data:
	@set -eu; input="$$ASN_INPUT"; \
	if [ -z "$$input" ]; then \
		input=$$(mktemp); trap 'rm -f "$$input"' EXIT; \
		curl --fail --silent --show-error --location https://iptoasn.com/data/ip2asn-combined.tsv.gz -o "$$input"; \
	fi; \
	go run ./internal/netasn/gen -input "$$input" -date "$$ASN_DATE"
