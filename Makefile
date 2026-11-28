BINARY := iampath
BUILD_DIR := bin
VERSION ?= dev
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
LDFLAGS := -s -w -X github.com/iampath/iampath/cmd/iampath/cli.Version=$(VERSION) -X github.com/iampath/iampath/cmd/iampath/cli.Commit=$(COMMIT)

.PHONY: all build test test-race vet fmt lint clean

all: fmt vet test-race build

build:
	@mkdir -p $(BUILD_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY) ./cmd/iampath

test:
	go test ./...

test-race:
	go test -race -cover ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w cmd internal pkg

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed; running go vet instead"; \
		go vet ./...; \
	fi

clean:
	rm -rf $(BUILD_DIR) coverage.txt coverage.html
