# LinkOn Client (`linkon-client`)

[![LinkOn Server](https://img.shields.io/badge/LinkOn-Server%20Repo-0079B8.svg?style=flat-square&logo=github&logoColor=white)](https://github.com/liberatti/linkon)
![Go](https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white)
![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-1E293B?style=flat-square&logo=linux&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-0EA5E9?style=flat-square&logo=docker&logoColor=white)
![Transport](https://img.shields.io/badge/WireGuard-Direct%20%7C%20wstunnel%20v10-7C3AED?style=flat-square&logo=wireguard&logoColor=white)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%99%A5-EA4AAA?style=flat-square&logo=github)](https://github.com/sponsors/liberatti)

Cliente multiplataforma (**Linux**, **macOS**, **Windows** e **Docker**) para conectar a servidores **[LinkOn](https://github.com/liberatti/linkon)** (WireGuard® Hub-and-Spoke) com suporte nativo a transporte **UDP direto** e **WebSocket (`wstunnel` v10)** em um único executável.

---

## Principais Recursos

- **WireGuard® em userspace (`wireguard-go`)** — cria interfaces TUN nativas (`/dev/net/tun` no Linux, `utun` no macOS e `wintun` embutida no Windows) sem dependências externas.
- **Transporte híbrido em processo único**:
  - **UDP Direto (`direct`)**: conexão WireGuard padrão diretamente ao `Endpoint`.
  - **WebSocket (`wstunnel` v10)**: túnel WebSocket ↔ UDP nativo sobre `ws://` / `wss://` com TLS do sistema, `path_prefix` configurável, keepalive e **reconexão automática com backoff exponencial**.
- **Desktop & Bandeja do Sistema (Systray + Web UI local)**:
  - Ícones de estado (`Desconectado`, `Conectando`, `Conectado`, `Erro`), monitoramento de IP overlay, modo ativo e tráfego `RX / TX` em tempo real.
  - Gerenciamento de múltiplos perfis com importação de `.conf` padrão do WireGuard ou bundles `.json` exportados pela API do LinkOn (`GET /api/peer/<id>/config?mode=wstunnel|direct&format=json`).
  - Toggle de inicialização com o sistema e visualização rápida de logs.
- **CLI & Container Linux**: execução headless em primeiro plano (`linkon-client up`), configuração via variáveis de ambiente (`LINKON_*`) e `HEALTHCHECK` nativo para Docker.
- **Segurança por padrão**: perfis salvos com permissão `0600`, Web UI restrita a loopback (`127.0.0.1`) e nenhuma exposição de `PrivateKey` ou `PresharedKey` em logs ou respostas da API local.

---

## Como Usar

### 1. Aplicativo Desktop (Bandeja / Interface Local)
1. Execute `linkon-client` (inicia na bandeja do sistema) ou `linkon-client ui` para abrir a janela diretamente.
2. Clique em **Importar configuração (`.conf` / `.json`)** e selecione:
   - Um bundle `.json` obtido do servidor LinkOn (os parâmetros de `wstunnel` são extraídos automaticamente); ou
   - Um arquivo `.conf` do WireGuard (opcionalmente informando URL `wss://` e `path_prefix`).
3. Clique em **Conectar**.

### 2. Uso via CLI
```bash
# Importar perfil em modo UDP direto
linkon-client import ./meu-peer.conf

# Importar .conf usando transporte WebSocket (wstunnel)
linkon-client import \
  --wstunnel-url wss://app.exemplo.com \
  --path-prefix linkon \
  ./meu-peer-wstunnel.conf

# Importar bundle JSON da API do LinkOn
linkon-client import ./peer-config.json

# Listar perfis importados
linkon-client profiles

# Conectar em primeiro plano (Ctrl+C desconecta e limpa rotas)
linkon-client up

# Consultar estado e tráfego
linkon-client status

# Desconectar instância CLI em execução
linkon-client down
```

### 3. Container Linux (Docker Compose)
Execute o cliente em container configurando a conexão por variáveis de ambiente:

```bash
cp .env.example .env
# Edite .env com os dados do peer
docker compose up -d --build
```

| Variável | Obrigatória | Descrição |
| --- | --- | --- |
| `LINKON_PRIVATE_KEY` | Sim | Chave privada WireGuard (Base64) |
| `LINKON_ADDRESS` | Sim | IP/CIDR da interface overlay (ex.: `10.100.1.10/32`) |
| `LINKON_PEER_PUBLIC_KEY` | Sim | Chave pública do servidor LinkOn (Base64) |
| `LINKON_ALLOWED_IPS` | Sim | Sub-redes roteadas pelo túnel (ex.: `10.100.0.0/16`) |
| `LINKON_TRANSPORT_MODE` | Não | `direct` (padrão) ou `wstunnel` |
| `LINKON_PEER_ENDPOINT` | Modo `direct` | Endereço `host:porta` UDP do servidor |
| `LINKON_WSTUNNEL_URL` | Modo `wstunnel` | URL `ws://` ou `wss://` do servidor wstunnel |
| `LINKON_WSTUNNEL_PATH_PREFIX` | Não | Prefixo de upgrade HTTP do wstunnel |
| `LINKON_WSTUNNEL_REMOTE_HOST` / `PORT` | Não | Destino UDP atrás do wstunnel (padrão `127.0.0.1:51820`) |
| `LINKON_PRESHARED_KEY`, `LINKON_DNS`, `LINKON_MTU`, `LINKON_KEEPALIVE`, `LINKON_PROFILE_NAME` | Não | Parâmetros opcionais do túnel e perfil |

#### Compartilhando serviços com outros peers (Sidecar de Rede)

Para publicar um serviço Docker (API, painel web, banco de dados, etc.) apenas dentro da VPN LinkOn — sem expor portas no host — conecte o serviço ao namespace de rede do `linkon-client` com `network_mode: "service:linkon-client"`.

O [docker-compose.yml](docker-compose.yml) já inclui o serviço de exemplo `test-http` (`nginx:alpine`):

```yaml
  test-http:
    image: nginx:alpine
    restart: unless-stopped
    network_mode: "service:linkon-client"
    depends_on:
      linkon-client:
        condition: service_healthy
```

Como funciona:
- **Mesma interface de rede (`linkon0`)**: o serviço herda o IP overlay definido em `LINKON_ADDRESS` (ex.: `10.100.1.3`). Outros peers autorizados no mesmo Space acessam diretamente em `http://10.100.1.3:80`.
- **Inicialização ordenada**: `condition: service_healthy` aguarda o `HEALTHCHECK` (`linkon-client status --check`) confirmar o túnel conectado antes de iniciar o serviço.
- **Sem `ports:` no sidecar**: para expor apenas na VPN não é necessário publicar portas no host (e o Docker não permite `ports:` em containers com `network_mode: "service:..."`).
- **Bind em `0.0.0.0`**: configure sua aplicação para escutar em `0.0.0.0:<porta>` (ou no IP overlay), evitando `127.0.0.1`.
- **Vários serviços no mesmo peer**: múltiplos containers podem usar `network_mode: "service:linkon-client"` simultaneamente, desde que utilizem portas distintas.

---

## Privilégios de Rede por Sistema Operacional

Criar interfaces TUN e aplicar rotas exige permissões elevadas em cada SO:

- **Linux (`CAP_NET_ADMIN`, sem rodar como root)**:
  ```bash
  sudo setcap cap_net_admin+ep ./linkon-client
  ./linkon-client
  ```
  Em serviços `systemd` (`linkon-client up`), configure `AmbientCapabilities=CAP_NET_ADMIN`.
- **macOS**: execute com `sudo ./linkon-client` (ou instale como `LaunchDaemon`).
- **Windows**: execute como **Administrador** (UAC) para criação do adaptador `Wintun` e configuração de rotas/DNS.
- **Docker**: conceda `cap_add: [NET_ADMIN]` e mapeie `/dev/net/tun:/dev/net/tun` (já configurados em [docker-compose.yml](docker-compose.yml)).

---

## Desenvolvimento e Compilação

Para arquitetura do código, dependências de build, cross-compile (Linux/macOS/Windows), geração de releases em `./dist/` e testes, consulte [README-DEV.md](README-DEV.md).
