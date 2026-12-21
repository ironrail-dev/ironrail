BINARY_NAME := ironrail
DEMO_BINARY := demo-mcp-server
BIN_DIR     := bin
VERSION     ?= 0.1.0
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo local)
LDFLAGS     := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: all build test test-race vet fmt demo clean

all: vet test build

build:
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME) ./cmd/ironrail
	go build -o $(BIN_DIR)/$(DEMO_BINARY) ./examples/demo-mcp-server

vet:
	go vet ./...

fmt:
	gofmt -w .

test:
	go test -v -count=1 ./...

test-race:
	go test -race -count=1 ./...

demo: build
	./$(BIN_DIR)/$(BINARY_NAME) proxy --config ./examples/ironrail.yaml -- ./$(BIN_DIR)/$(DEMO_BINARY)

clean:
	rm -rf $(BIN_DIR) coverage.out
