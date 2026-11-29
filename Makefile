BINARY := iampath
BUILD_DIR := bin
VERSION ?= dev
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
LDFLAGS := -s -w -X github.com/iampath/iampath/cmd/iampath/cli.Version=$(VERSION) -X github.com/iampath/iampath/cmd/iampath/cli.Commit=$(COMMIT)

.PHONY: all build docker-build test test-race test-integration emulator-up emulator-down lab-up lab-verify lab-down vet fmt lint clean

all: fmt vet test-race build

build:
	@mkdir -p $(BUILD_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY) ./cmd/iampath

docker-build:
	docker build -t iampath:$(VERSION) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) .

test:
	go test ./...

test-race:
	go test -race -cover ./...

emulator-up:
	@mkdir -p $(HOME)/.aws/emulator
	EMULATOR_UID=$$(id -u) EMULATOR_GID=$$(id -g) docker compose -f docker-compose.emulator.yml up -d --build

emulator-down:
	docker compose -f docker-compose.emulator.yml down

test-integration:
	./test/emulator/run-integration.sh

# Terraform lab in a real AWS test account; see test/lab/README.md. Costs about $0.10/hour while up.
LAB_REGION ?= us-east-1

lab-up:
	terraform -chdir=test/lab/terraform init -input=false
	terraform -chdir=test/lab/terraform apply -var region=$(LAB_REGION)

lab-verify:
	./test/lab/verify.sh

lab-down:
	terraform -chdir=test/lab/terraform destroy -var region=$(LAB_REGION)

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
