# LinkOn Client — Guia de Desenvolvimento

Este documento cobre a arquitetura interna, dependências de compilação, build de releases (Linux, macOS, Windows e Docker) e execução de testes do `linkon-client`.

Para visão geral do produto e guia de uso, consulte [README.md](README.md).

---

## Estrutura do Projeto

```text
client/
├── cmd/linkon-client/          # Entrypoint (Systray padrão + CLI: tray, ui, up, down, status, import, profiles)
├── internal/
│   ├── config/                 # Parser .conf WireGuard, bundle JSON LinkOn, loader de env e store (0600)
│   ├── transport/              # Transporte UDP direto e ponte nativa wstunnel v10 (backoff exponencial)
│   ├── tunnel/                 # Engine wireguard-go, UAPI, monitoramento RX/TX e handshake
│   ├── platform/               # TUN, rotas, DNS, privilégios, autostart (_linux, _darwin, _windows) e wintun
│   ├── tray/                   # Menu Systray, eventos e notificações (fyne.io/systray)
│   └── ui/                     # Servidor HTTP loopback (127.0.0.1), Web UI embarcada e janelas nativas
├── assets/icons/               # Ícones SVG, PNG e ICO por estado (go:embed)
├── docker/
│   └── Dockerfile.release      # Cross-compile Linux + Windows (com wintun.dll embutida) -> dist/
├── tests/                      # Testes unitários e de integração (config, platform, transport, tunnel, ui)
├── Dockerfile                  # Imagem Linux runtime multi-stage (Alpine + iproute2 + ca-certificates)
├── docker-compose.yml          # Execução do container Linux runtime via variáveis LINKON_*
├── docker-compose.release.yml  # Orquestração do build de releases em ./dist/
├── Makefile
└── .goreleaser.yaml
```

---

## Requisitos e Dependências de Sistema

### Requisitos comuns
- **Go 1.26+** (conforme `go.mod`)

### Linux
`fyne.io/systray` v1.12+ comunica-se via **D-Bus StatusNotifierItem** em Go puro (`CGO_ENABLED=0`). Em desktops GNOME, recomenda-se a extensão *AppIndicator and KStatusNotifierItem Support*. Para ambientes legados ou ferramentas auxiliares de desktop:

```bash
# Debian / Ubuntu
sudo apt-get install -y libayatana-appindicator3-dev zenity libnotify-bin iproute2

# Compilar linux/amd64 e linux/arm64
make build-linux
```

### macOS
Requer Xcode Command Line Tools (`CGO_ENABLED=1` para Cocoa/Systray):

```bash
xcode-select --install
make build-darwin
```

### Windows
O binário `linkon-client.exe` embute a `wintun.dll` assinada via `go:embed` (`internal/platform/wintun/`) e pode ser compilado via cross-compile a partir do Linux (`CGO_ENABLED=0`):

```bash
# Baixa automaticamente a Wintun oficial e compila windows/amd64 e windows/arm64
make build-windows
```

Para fornecer as DLLs manualmente, baixe o pacote oficial em https://www.wintun.net/ e copie `wintun_amd64.dll` e `wintun_arm64.dll` para `internal/platform/wintun/`.

---

## Build via Docker

### 1. Build de releases (Linux + Windows) sem instalar Go localmente
Gera os binários (`linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64` com `wintun.dll` embutida), pacotes `.tar.gz`/`.zip` e `checksums.txt` em `./dist/bin/` e `./dist/packages/`:

```bash
make docker-release
# ou diretamente:
docker compose -f docker-compose.release.yml up --build
# com versão personalizada:
VERSION=v1.0.0 docker compose -f docker-compose.release.yml run --rm --build builder
```

### 2. Build da imagem Linux runtime
Compila a imagem mínima (`alpine:3.21` + `iproute2` + `ca-certificates`) com `HEALTHCHECK` nativo (`linkon-client status --check`) e `CMD ["up", "--from-env"]`:

```bash
make docker-build
# ou multi-arch via buildx:
docker buildx build --platform linux/amd64,linux/arm64 -t linkon-client:dev .
```

---

## Testes e Validação

```bash
# Análise estática
make vet

# Suíte de testes com race detector
make test

# Verificação rápida de cross-compile (Linux e Windows)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
```
