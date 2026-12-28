# LinkOn Client (`linkon-client`)

Aplicativo Desktop/Tray multiplataforma (**Linux**, **macOS** e **Windows**) em **Go** para conectar a servidores **LinkOn** (Hub-and-Spoke WireGuard®) com suporte nativo a transporte **UDP direto** e **WebSocket (`wstunnel` v10)** em um único executável.

---

## Recursos

- **WireGuard® em userspace (`wireguard-go`)** com interface TUN nativa (`/dev/net/tun` no Linux, `utun` no macOS e `wintun` no Windows).
- **Transporte híbrido em processo único**:
  - **UDP Direto (`direct`)**: conecta diretamente ao `Endpoint` do arquivo `.conf`.
  - **WebSocket (`wstunnel` v10)**: ponte nativa WebSocket ↔ UDP em Go puro (`ws://`, `wss://`, TLS padrão do sistema, `path_prefix` configurável, ping/pong keepalive e **reconexão automática com backoff exponencial**).
- **Systray interativo (`fyne.io/systray`)**:
  - Ícones embutidos (`go:embed`) por estado: `Desconectado`, `Conectando...`, `Conectado` e `Erro`.
  - Cabeçalho com estado atual, IP overlay, modo ativo (`UDP` ou `WebSocket`) e tráfego `RX / TX` em tempo real.
  - Submenu **Perfis** para alternar rapidamente entre perfis importados.
  - Importação de arquivos `.conf` padrão do WireGuard ou bundles `.json` da API do LinkOn (`GET /api/peer/<id>/config?mode=wstunnel|direct&format=json`).
  - Abertura rápida de logs, toggle **Iniciar com o sistema** e encerramento limpo (`SIGINT`/`SIGTERM`).
- **Segurança**: perfis gravados com permissão `0600` no diretório de configuração do usuário; `PrivateKey` e `PresharedKey` nunca são gravados em logs.

---

## Estrutura do Projeto

```text
client/
├── cmd/linkon-client/       # Entrypoint (Systray padrão + CLI: up, down, status, import, profiles)
├── internal/
│   ├── config/              # Parser .conf WireGuard, bundle JSON LinkOn e store de perfis (0600)
│   ├── transport/           # Transporte UDP direto e ponte nativa wstunnel v10 (backoff exponencial)
│   ├── tunnel/              # Engine wireguard-go, UAPI, monitoramento RX/TX e handshake
│   ├── platform/            # Rede, rotas, DNS, privilégios e autostart (_linux, _darwin, _windows)
│   └── tray/                # Menu Systray, eventos e notificações
├── assets/icons/            # Ícones SVG, PNG e ICO por estado (go:embed)
├── Makefile
└── .goreleaser.yaml
```

---

## Dependências de Sistema e Compilação

### Requisitos comuns
- **Go 1.24+**

### Linux
`fyne.io/systray` v1.12+ comunica-se via **D-Bus StatusNotifierItem** em Go puro (`CGO_ENABLED=0`). Em desktops GNOME, recomenda-se a extensão *AppIndicator and KStatusNotifierItem Support*. Para ambientes legados ou desenvolvimento GTK/AppIndicator:

```bash
# Debian / Ubuntu
sudo apt-get install -y libayatana-appindicator3-dev zenity libnotify-bin iproute2

# Compilar
make build-linux
```

### macOS
Requer Xcode Command Line Tools (`CGO_ENABLED=1` para Cocoa/Systray):

```bash
xcode-select --install
make build-darwin
```

### Windows
Para embutir `wintun.dll` diretamente no binário único `linkon-client.exe`:
1. Baixe o binário assinado oficial em https://www.wintun.net/
2. Copie `wintun.dll` (ou `wintun_amd64.dll` / `wintun_arm64.dll`) para `internal/platform/wintun/`
3. Compile (pode ser cross-compiled do Linux):

```bash
make build-windows
```

### Build local via Docker Compose (Linux + Windows)
Para compilar todos os binários (`linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64` com `wintun.dll` embutida) sem instalar Go localmente:

```bash
docker compose up --build
# ou com versão personalizada:
VERSION=v1.0.0 docker compose run --rm --build builder
```

Os binários finais e pacotes compactados (`.tar.gz`, `.zip` e `checksums.txt`) serão gerados em `./dist/bin/` e `./dist/packages/`.

---

## Privilégios Administrativos (TUN e Rotas)

Criar interfaces TUN e alterar tabelas de rotas exige privilégios elevados em cada SO:

### Linux (`CAP_NET_ADMIN` — sem precisar rodar como root)
```bash
sudo setcap cap_net_admin+ep ./dist/linkon-client
./dist/linkon-client
```
Ou para execução headless via `systemd` (`linkon-client up`), configure `AmbientCapabilities=CAP_NET_ADMIN` na unit do serviço.

### macOS
Execute com `sudo` (ou instale como `LaunchDaemon` para execução em background):
```bash
sudo ./dist/linkon-client
```

### Windows
Execute como **Administrador** (UAC) para permitir que o driver `Wintun` crie o adaptador e o `netsh` aplique rotas/DNS.

---

## Como Conectar a um Servidor LinkOn

### 1. Importar perfil via Bandeja (Systray)
1. Inicie `./dist/linkon-client`.
2. Clique no ícone da bandeja → **Importar configuração (`.conf` / `.json`)...**
3. Selecione:
   - Um bundle `.json` obtido de `GET /api/peer/<id>/config?mode=wstunnel&format=json` (o `wstunnel_command` e `path_prefix` são extraídos automaticamente); ou
   - Um arquivo `.conf` do WireGuard (opcionalmente informe a URL `wss://` e o `path_prefix` na janela de diálogo para ativar o modo WebSocket).
4. Clique em **Conectar**.

### 2. Uso via CLI (opcional / headless)
```bash
# Importar perfil em modo UDP direto
./dist/linkon-client import ./meu-peer.conf

# Importar .conf usando transporte WebSocket (wstunnel)
./dist/linkon-client import \
  --wstunnel-url wss://app.exemplo.com \
  --path-prefix linkon \
  ./meu-peer-wstunnel.conf

# Importar bundle JSON da API do LinkOn
./dist/linkon-client import ./peer-config.json

# Listar perfis importados
./dist/linkon-client profiles

# Conectar em primeiro plano (Ctrl+C desconecta e limpa rotas)
./dist/linkon-client up

# Consultar estado e tráfego
./dist/linkon-client status

# Desconectar instância CLI em execução
./dist/linkon-client down
```

---

## Testes

```bash
make test
make vet
```
