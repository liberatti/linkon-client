APP_NAME := linkon-client
PKG      := ./cmd/linkon-client
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
LDFLAGS  := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
DIST_DIR := dist

.PHONY: all build test vet clean fetch-wintun build-linux build-darwin build-windows docker-build docker-release

all: test build

build:
	@mkdir -p $(DIST_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(APP_NAME) $(PKG)

test:
	go test -race -v ./...

vet:
	go vet ./...

build-linux:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(APP_NAME)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(APP_NAME)-linux-arm64 $(PKG)

# macOS systray requires CGO (Cocoa) — run on macOS or with osxcross
build-darwin:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(APP_NAME)-darwin-amd64 $(PKG)
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(APP_NAME)-darwin-arm64 $(PKG)

WINTUN_VERSION ?= 0.14.1

fetch-wintun:
	@if [ ! -f internal/platform/wintun/wintun_amd64.dll ] || [ ! -f internal/platform/wintun/wintun_arm64.dll ]; then \
		echo "==> Downloading Wintun $(WINTUN_VERSION) DLLs to embed in Windows binaries..."; \
		curl -fsSL "https://www.wintun.net/builds/wintun-$(WINTUN_VERSION).zip" -o /tmp/wintun.zip && \
		unzip -oq /tmp/wintun.zip -d /tmp/wintun && \
		cp /tmp/wintun/wintun/bin/amd64/wintun.dll internal/platform/wintun/wintun_amd64.dll && \
		cp /tmp/wintun/wintun/bin/arm64/wintun.dll internal/platform/wintun/wintun_arm64.dll && \
		rm -rf /tmp/wintun /tmp/wintun.zip; \
	fi

# Windows GUI/Tray build (-H=windowsgui hides the console window, wintun.dll embedded via go:embed)
build-windows: fetch-wintun
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS) -H=windowsgui" -o $(DIST_DIR)/$(APP_NAME)-windows-amd64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags "$(LDFLAGS) -H=windowsgui" -o $(DIST_DIR)/$(APP_NAME)-windows-arm64.exe $(PKG)

docker-build:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t $(APP_NAME):$(VERSION) .

docker-release:
	VERSION=$(VERSION) COMMIT=$(COMMIT) docker compose -f docker-compose.release.yml run --rm --build builder

clean:
	rm -rf $(DIST_DIR)
