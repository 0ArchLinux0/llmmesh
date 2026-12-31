BINARY := llmmesh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.2.0")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
DATE    ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: all build build-all build-desktop test test-race vet fmt cross-compile check clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/llmmesh

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 -v ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

build-all: cross-compile

build-desktop:
	@mkdir -p dist
	cd desktop && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o ../dist/$(BINARY)-desktop-linux-amd64 .
	@ls -lh dist/$(BINARY)-desktop-linux-amd64

cross-compile:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64  ./cmd/llmmesh
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64  ./cmd/llmmesh
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64   ./cmd/llmmesh
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64   ./cmd/llmmesh
	@ls -lh dist/

check: vet test-race cross-compile

clean:
	rm -rf bin dist
