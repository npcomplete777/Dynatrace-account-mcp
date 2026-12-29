BINARY      := dynatrace-account-mcp
MODULE      := dynatrace-account-mcp
VERSION_PKG := $(MODULE)/internal/version

VERSION     ?= $(shell git describe --tags --exact-match 2>/dev/null || tr -d '[:space:]' < VERSION 2>/dev/null || git describe --tags --always --dirty 2>/dev/null || echo dev)
GIT_COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
  -X '$(VERSION_PKG).Version=$(VERSION)' \
  -X '$(VERSION_PKG).GitCommit=$(GIT_COMMIT)' \
  -X '$(VERSION_PKG).BuildDate=$(BUILD_DATE)'

BIN_DIR    ?= ./bin
OUTPUT_DIR ?= $(BIN_DIR)
DIST_DIR   ?= ./dist

.PHONY: build build-all clean tidy test test-race vet fmt fmt-check vulncheck docker version release

build:
	@mkdir -p $(OUTPUT_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUTPUT_DIR)/$(BINARY) ./cmd/server

test:
	go test -race -count=1 ./...

test-race: test

fmt:
	gofmt -w .

fmt-check:
	@unformatted=$$(gofmt -l . 2>/dev/null); \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt -w required for:"; \
		echo "$$unformatted" | sed 's|^|  |'; \
		exit 1; \
	fi

vet: fmt-check
	go vet ./...

tidy:
	go mod tidy

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

docker:
	docker build \
		--build-arg VERSION="$(VERSION)" \
		--build-arg GIT_COMMIT="$(GIT_COMMIT)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		-t $(BINARY):$(VERSION) .

clean:
	rm -rf $(OUTPUT_DIR)/$(BINARY) $(DIST_DIR) ./$(BINARY)

version:
	@echo $(VERSION)

release:
	@VERSION=$$(tr -d '[:space:]' < VERSION) && \
	git tag -a "$$VERSION" -m "$$VERSION" && \
	git push origin "$$VERSION" && \
	echo "Tagged and pushed $$VERSION"

build-all:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64       ./cmd/server
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-arm64       ./cmd/server
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-amd64      ./cmd/server
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-arm64      ./cmd/server
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-windows-amd64.exe ./cmd/server
