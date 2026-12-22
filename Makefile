BINARY    := netwatch
BUILD_DIR := build
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -buildid= -X main.version=$(VERSION)
GOBUILD   := CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)'
FUZZTIME  ?= 30s
OUI_BASE  := https://standards-oui.ieee.org
GEO_BASE  := https://github.com/sapics/ip-location-db/releases/download

.PHONY: all build build-ebpf test test-coverage lint staticcheck vulcheck fuzz bench release demo oui geoip clean install \
	list-interfaces help

all: lint test build ## Lint, test and build (the default)

build: ## Build build/netwatch for this machine
	$(GOBUILD) -o $(BUILD_DIR)/$(BINARY) ./cmd/netwatch

build-ebpf: ## Build with eBPF process attribution (experimental)
	$(GOBUILD) -tags ebpf -o $(BUILD_DIR)/$(BINARY)-ebpf ./cmd/netwatch

# Tests that drop privileges need a build without cgo, which -race does not allow.
test: ## Run all tests with the race detector
	go test -race ./...
	CGO_ENABLED=0 go test ./internal/privs ./cmd/netwatch

test-coverage: ## Run all tests and report coverage
	go test -race -coverprofile=coverage.out ./...
	CGO_ENABLED=0 go test ./internal/privs ./cmd/netwatch
	go tool cover -func=coverage.out | tail -1

lint: ## Check formatting and run go vet
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt"; exit 1; }
	go vet ./...
	go vet -tags ebpf ./internal/procattr

staticcheck: ## Run staticcheck (must be installed)
	staticcheck ./...

vulcheck: ## Run govulncheck (must be installed)
	govulncheck ./...

# Runs all fuzz targets at the same time, two workers each.
fuzz: ## Run all fuzz targets in parallel (FUZZTIME=30s each)
	@set -e; mkdir -p $(BUILD_DIR)/fuzz; pids=; \
	for pkg in $$(grep -rl '^func Fuzz' --include='*_test.go' internal | xargs -n1 dirname | sort -u); do \
	  for f in $$(grep -hoE '^func Fuzz[A-Za-z0-9]+' $$pkg/*_test.go | cut -c6-); do \
	    log=$(BUILD_DIR)/fuzz/$$f.log; \
	    ( go test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 20x -parallel 2 ./$$pkg >$$log 2>&1 && echo "ok   $$f  $$(grep -o 'execs: [0-9]*' $$log | tail -1)" || { echo "FAIL $$f"; cat $$log; exit 1; } ) & pids="$$pids $$!"; \
	  done; \
	done; rc=0; for p in $$pids; do wait $$p || rc=1; done; exit $$rc

bench: ## Run the benchmarks
	go test -run '^$$' -bench . -benchmem ./internal/decode ./internal/flows ./internal/engine ./internal/geoip

release: ## Build static amd64 and arm64 binaries with checksums
	rm -rf $(BUILD_DIR)/release && mkdir -p $(BUILD_DIR)/release
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o $(BUILD_DIR)/release/$(BINARY)-linux-amd64 ./cmd/netwatch
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o $(BUILD_DIR)/release/$(BINARY)-linux-arm64 ./cmd/netwatch
	cd $(BUILD_DIR)/release && sha256sum $(BINARY)-* > SHA256SUMS && cat SHA256SUMS

demo: build ## Show the web UI with synthetic traffic; needs no privileges
	go run ./tools/demopcap $(BUILD_DIR)/demo.pcap
	$(BUILD_DIR)/$(BINARY) run --read $(BUILD_DIR)/demo.pcap

oui: ## Download and rebuild the MAC vendor table
	mkdir -p $(BUILD_DIR)/oui
	for f in oui/oui oui28/mam oui36/oui36; do curl -fsS -o $(BUILD_DIR)/oui/$$(basename $$f).csv $(OUI_BASE)/$$f.csv || exit 1; done
	go run ./tools/ouigen -o internal/discovery/oui.tsv.gz $(BUILD_DIR)/oui/*.csv

geoip: ## Download and rebuild the GeoIP table; run before a release
	mkdir -p $(BUILD_DIR)/geoip
	cd $(BUILD_DIR)/geoip && for f in user-country-ipv4 user-country-ipv6 origin-asn-ipv4 origin-asn-ipv6; do \
	  curl -fsSLR -o $$f.csv $(GEO_BASE)/latest/$$f.csv && curl -fsSL $(GEO_BASE)/checksum/$$f.csv.sha256 | sha256sum -c - || exit 1; \
	done
	go run ./tools/geoipgen -country $(BUILD_DIR)/geoip/user-country-ipv4.csv,$(BUILD_DIR)/geoip/user-country-ipv6.csv \
	  -asn $(BUILD_DIR)/geoip/origin-asn-ipv4.csv,$(BUILD_DIR)/geoip/origin-asn-ipv6.csv

install: ## Install build/netwatch to /usr/local/bin with sudo; run "make build" first
	@test -f $(BUILD_DIR)/$(BINARY) || { echo "run 'make build' first"; exit 1; }
	sudo install $(BUILD_DIR)/$(BINARY) /usr/local/bin/

list-interfaces: ## List the network interfaces netwatch can monitor
	@CGO_ENABLED=0 go run ./cmd/netwatch list-interfaces

clean: ## Remove build output
	rm -rf $(BUILD_DIR) coverage.out

# "make --help" is answered by make itself, so this is "make help".
help: ## Show this list
	@echo "Usage: make [target] [VERSION=v1.2.3] [FUZZTIME=30s]"
	@echo
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  %-16s %s\n", $$1, $$2 }' $(firstword $(MAKEFILE_LIST))
