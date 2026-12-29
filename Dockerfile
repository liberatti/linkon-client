FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=local

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/linkon-client ./cmd/linkon-client

FROM alpine:3.21 AS runtime

RUN apk add --no-cache iproute2 ca-certificates

COPY --from=builder /out/linkon-client /usr/local/bin/linkon-client

ENV LINKON_CONFIG_DIR=/var/lib/linkon-client

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["linkon-client", "status", "--check"]

ENTRYPOINT ["/usr/local/bin/linkon-client"]
CMD ["up", "--from-env"]
