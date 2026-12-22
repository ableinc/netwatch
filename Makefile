BINARY    := netwatch
BUILD_DIR := build
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -buildid= -X main.version=$(VERSION)
GOBUILD   := CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)'
FUZZTIME  ?= 30s
OUI_BASE  := https://standards-oui.ieee.org

.PHONY: all build build-ebpf test test-coverage lint staticcheck vulcheck fuzz bench release demo oui clean

all: lint test build

build:
	$(GOBUILD) -o $(BUILD_DIR)/$(BINARY) ./cmd/netwatch

# Adds the optional tracepoint-based process attribution.
build-ebpf:
	$(GOBUILD) -tags ebpf -o $(BUILD_DIR)/$(BINARY)-ebpf ./cmd/netwatch

# Tests that drop privileges need a build without cgo, which -race does not allow.
test:
	go test -race ./...
	CGO_ENABLED=0 go test ./internal/privs ./cmd/netwatch

test-coverage:
	go test -race -coverprofile=coverage.out ./...
	CGO_ENABLED=0 go test ./internal/privs ./cmd/netwatch
	go tool cover -func=coverage.out | tail -1

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt"; exit 1; }
	go vet ./...
	go vet -tags ebpf ./internal/procattr

staticcheck:
	staticcheck ./...

vulcheck:
	govulncheck ./...

# Runs all fuzz targets at the same time, two workers each.
fuzz:
	@set -e; mkdir -p $(BUILD_DIR)/fuzz; pids=; \
	for pkg in $$(grep -rl '^func Fuzz' --include='*_test.go' internal | xargs -n1 dirname | sort -u); do \
	  for f in $$(grep -hoE '^func Fuzz[A-Za-z0-9]+' $$pkg/*_test.go | cut -c6-); do \
	    log=$(BUILD_DIR)/fuzz/$$f.log; \
	    ( go test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 20x -parallel 2 ./$$pkg >$$log 2>&1 && echo "ok   $$f  $$(grep -o 'execs: [0-9]*' $$log | tail -1)" || { echo "FAIL $$f"; cat $$log; exit 1; } ) & pids="$$pids $$!"; \
	  done; \
	done; rc=0; for p in $$pids; do wait $$p || rc=1; done; exit $$rc

bench:
	go test -run '^$$' -bench . -benchmem ./internal/decode ./internal/flows ./internal/engine

release:
	rm -rf $(BUILD_DIR)/release && mkdir -p $(BUILD_DIR)/release
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o $(BUILD_DIR)/release/$(BINARY)-linux-amd64 ./cmd/netwatch
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o $(BUILD_DIR)/release/$(BINARY)-linux-arm64 ./cmd/netwatch
	cd $(BUILD_DIR)/release && sha256sum $(BINARY)-* > SHA256SUMS && cat SHA256SUMS

# Synthetic traffic in the real UI; needs no privileges.
demo: build
	go run ./tools/demopcap $(BUILD_DIR)/demo.pcap
	$(BUILD_DIR)/$(BINARY) run --read $(BUILD_DIR)/demo.pcap

# Refreshes the embedded MAC vendor table from the IEEE registry.
oui:
	mkdir -p $(BUILD_DIR)/oui
	for f in oui/oui oui28/mam oui36/oui36; do curl -fsS -o $(BUILD_DIR)/oui/$$(basename $$f).csv $(OUI_BASE)/$$f.csv || exit 1; done
	go run ./tools/ouigen -o internal/discovery/oui.tsv.gz $(BUILD_DIR)/oui/*.csv

clean:
	rm -rf $(BUILD_DIR) coverage.out
