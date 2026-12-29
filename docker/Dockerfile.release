FROM golang:1.26-alpine AS builder

RUN apk add --no-cache bash ca-certificates coreutils curl tar unzip zip

WORKDIR /src

# Cache Go dependencies first
COPY go.mod go.sum ./
RUN go mod download

# Download official signed Wintun DLLs to embed inside Windows binaries
ARG WINTUN_VERSION=0.14.1
RUN mkdir -p internal/platform/wintun \
    && curl -fsSL "https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip" -o /tmp/wintun.zip \
    && unzip -q /tmp/wintun.zip -d /tmp/wintun \
    && cp /tmp/wintun/wintun/bin/amd64/wintun.dll internal/platform/wintun/wintun_amd64.dll \
    && cp /tmp/wintun/wintun/bin/arm64/wintun.dll internal/platform/wintun/wintun_arm64.dll \
    && rm -rf /tmp/wintun /tmp/wintun.zip

# Copy source code
COPY . .

ENV VERSION=dev \
    COMMIT=local \
    SKIP_TESTS=0 \
    OUT_DIR=/out

CMD ["bash", "-euo", "pipefail", "-c", "\
  mkdir -p \"${OUT_DIR}/bin\" \"${OUT_DIR}/packages\" && \
  if [ \"${SKIP_TESTS}\" != \"1\" ]; then \
    echo '==> Running go vet & go test...' && \
    go vet ./... && \
    go test -v ./...; \
  fi && \
  build_target() { \
    local goos=\"$1\" goarch=\"$2\" ext=\"$3\" archive=\"$4\"; \
    local ldflags=\"-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}\"; \
    if [ \"${goos}\" = \"windows\" ]; then ldflags=\"${ldflags} -H=windowsgui\"; fi; \
    local out_bin=\"linkon-client-${goos}-${goarch}${ext}\"; \
    echo \"==> Building ${out_bin}...\"; \
    CGO_ENABLED=0 GOOS=\"${goos}\" GOARCH=\"${goarch}\" \
      go build -ldflags \"${ldflags}\" -o \"${OUT_DIR}/bin/${out_bin}\" ./cmd/linkon-client; \
    local pkg_base=\"linkon-client-${VERSION}-${goos}-${goarch}\"; \
    local stage_dir=\"/tmp/pkg-${goos}-${goarch}\"; \
    rm -rf \"${stage_dir}\" && mkdir -p \"${stage_dir}\"; \
    cp \"${OUT_DIR}/bin/${out_bin}\" \"${stage_dir}/linkon-client${ext}\"; \
    if [ \"${archive}\" = \"zip\" ]; then \
      (cd \"${stage_dir}\" && zip -q \"${OUT_DIR}/packages/${pkg_base}.zip\" \"linkon-client${ext}\"); \
    else \
      tar -czf \"${OUT_DIR}/packages/${pkg_base}.tar.gz\" -C \"${stage_dir}\" \"linkon-client${ext}\"; \
    fi; \
    rm -rf \"${stage_dir}\"; \
  } && \
  build_target linux amd64 '' tar.gz && \
  build_target linux arm64 '' tar.gz && \
  build_target windows amd64 .exe zip && \
  build_target windows arm64 .exe zip && \
  (cd \"${OUT_DIR}/packages\" && sha256sum *.tar.gz *.zip > checksums.txt) && \
  echo '==> Build concluído! Arquivos em dist/:' && \
  ls -lh \"${OUT_DIR}/bin\" \"${OUT_DIR}/packages\" \
"]
