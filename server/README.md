# Zome MCP — servidor

Servidor MCP (C# / .NET 8, `ModelContextProtocol` 2.4.1) que deixa um LLM consultar, **só em leitura**, o schema semântico `sem` da BD `mcp` (SQL Server). Cada utilizador vê apenas o seu âmbito (consultor / Hub Director / MASTER / grants manuais), aplicado **dentro da BD**.

## Como funciona
1. O cliente MCP autentica-se com SSO Microsoft Entra (email Zome). Dois modos, mutuamente exclusivos: **OAuth Broker** (recomendado, ver abaixo: o MCP é o Authorization Server; suporta DCR/CIMD de ChatGPT e claude.ai) ou **Entra directo** (`ZOME__EntraId__*`: o servidor valida o JWT do Entra — tenant, audience, scope `access_as_user`, domínio de email exacto, sem convidados `#EXT#` — mas obriga a registar os redirects de cada cliente no Entra).
2. `executar_consulta` passa o SQL pelo **SqlGuard** (parser ScriptDom): 1 único `SELECT`, só `sem.*`, funções em allowlist, sem variáveis/`INTO`/`EXEC`/`OPENROWSET`/hints. O que corre é o SQL **regenerado da AST**.
3. O `QueryExecutor` abre uma ligação nova (`Pooling=False`), chama `acl.sp_open_session(email, segredo)` (a BD fixa a identidade em `SESSION_CONTEXT` read-only), regista auditoria, executa com timeout e limite de linhas.
4. As views `sem.*` filtram por `acl.fn_scope_*`. **A garantia de isolamento está na BD**, não neste servidor. O role `mcp_runtime` só tem `SELECT` em `sem` + `EXEC` de 3 procedures; o arranque recusa ligar com um login sysadmin/db_owner ou com acesso a `raw`/`acl`.

Ferramentas: `listar_vistas`, `descrever_vista`, `executar_consulta`, `obter_instrucoes` + resource `zome://instrucoes`. As regras de negócio para o LLM estão em `src/ZomeMcp/instructions.md`.

## SPA de administração de acessos (`/admin`)
Gere `acl.grant_manual` (pessoa / hub / business group / rede / MASTER, com validade e motivo) e o bloqueio de utilizadores; mostra o registo de alterações (`audit.acl_change`), as cargas do ETL (`etl.v_etl_log`) e as consultas do MCP (`audit.query_log`). A revogação é imediata (o MCP abre uma sessão nova por consulta).
- **Sem autenticação por agora**, mas só responde a redes internas (`ZOME__Admin__AllowedNetworks`, por defeito 127/8, 10/8, 172.16/12, 192.168/16) e recusa pedidos com `X-Forwarded-For` não tratado (proxy não configurado em `ZOME__KnownNetworks`). `0.0.0.0/0,::/0` abre a todos (não recomendado: esta SPA dá MASTER).
- Usa um login **próprio** (`ZOME__Admin__ConnectionString`, role `mcp_admin`, `sql/16`), nunca o de leitura do MCP; o arranque recusa strings iguais.
- Pedidos que alteram exigem o cabeçalho `X-Requested-With: zome-admin` (CSRF); a SPA é embebida no assembly e só escreve texto no DOM (CSP restritiva).
- `ZOME__Admin__Enabled=false` desliga a rota (404). `Admin.RequireAuthentication=true` ainda não é suportado (login Entra da SPA por fazer).

## OAuth Broker (ChatGPT / claude.ai)
O MCP é o Authorization Server dos clientes (DCR + CIMD + PKCE S256, tokens opacos `zma_…` guardados só em hash na BD, refresh com rotação e deteção de reutilização); o Entra é só o IdP do login. Basta **uma app registration Entra** e **um redirect**.
- Endpoint do MCP: `https://mcp.zome.pt/mcp`. Redirect URI único no Entra: **`https://mcp.zome.pt/oauth/callback`** (local: `http://localhost:8088/oauth/callback`). A app cria-se com `scripts/entra/criar_app_broker.ps1 -TenantId <guid>` (não regista nada de clientes: ChatGPT/Claude registam-se sozinhos).
- Ativar: `ZOME__Broker__Enabled=true`, `ZOME__Broker__ConnectionString` (login `mcp_oauth_login`, role `mcp_oauth` de `sql/18_mcp_oauth.sql`; distinto do de leitura e do de admin), `EntraBroker__TenantId/ClientId/ClientSecret` (o tenant **não** tem valor por defeito; domínio por defeito `zome.pt`). Com o broker ligado `ZOME__EntraId__Enabled` tem de ser `false`.
- Quem pode entrar: o email do login tem de ser do domínio `zome.pt` e corresponder a um `acl.principal` ativo e não revogado (`oauth.sp_check_access`, `EXECUTE AS OWNER`: o role do broker não lê o schema `acl`). O âmbito de cada consulta continua a ser decidido na BD (`acl.sp_open_session`).
- Endpoints: `/.well-known/oauth-protected-resource[/mcp]`, `/.well-known/oauth-authorization-server`, `/oauth/authorize|token|revoke|register`, `/oauth/callback`. Limites por IP (`ZOME__Broker__RateLimit__*`, `Dcr__*`; atrás do Traefik conta o IP real via `ZOME__KnownNetworks`); cookies `zome.sso` / `zome.csrf`; chaves do DataProtection em `oauth.dp_keys` (nada em disco, o container é `read_only`). O `/admin` não é afetado.
- Runbook (BD): `EXEC oauth.sp_revogar_sessoes  = '…'`, `EXEC oauth.sp_bloquear_cliente  = '…'`. Auditoria em `oauth.audit_event`.
- O arranque recusa ligar se o login do broker for sysadmin/`db_owner`, ler `raw/sem/acl/etl/audit`, ou se o schema `oauth` não existir.

### Manual e regras (separador "Manual e regras" do `/admin`)
Dois documentos em Markdown, guardados em `kb.documento` (script `19_mcp_kb.sql`) com histórico de versões e controlo de concorrência: **Business rules** (servido pela ferramenta `obter_instrucoes`; enquanto estiver vazio o MCP usa o `instructions.md` que vem com o servidor) e **Manual de procedimentos** (ferramenta `manual_de_procedimentos`). As alterações valem logo que gravadas. O MCP lê-os com o login de leitura (só `SELECT` em `kb.documento`); a SPA grava só por `kb.sp_doc_save`.

## Pré-requisitos na BD (ordem)
`sql/10` → `11` → `12` (o `11` já torna o ETL automático; o `13` é opcional) → 1.ª carga (arranca sozinha) → `14` → `15` → `16` (gestão de acessos) → `18` (OAuth Broker; só se o broker for usado), ou `sql/install.ps1` (que **não** inclui o `18`: aplicar à parte). Depois criar o login de runtime, `EXEC acl.sp_set_secret` e o primeiro MASTER (exemplos comentados em `sql/14_mcp_acl.sql`).

## Configuração (env `ZOME__*`)
| Variável | Descrição |
|---|---|
| `ZOME__ConnectionString` | login de leitura (role `mcp_runtime`) |
| `ZOME__SessionSecret` | ≥ 32 chars; igual ao passado a `acl.sp_set_secret` |
| `ZOME__Mcp__PublicBaseUrl` | URL https público (sem `/` final) |
| `ZOME__Broker__Enabled/ConnectionString` + `EntraBroker__TenantId/ClientId/ClientSecret/AllowedEmailDomain` | OAuth Broker (ver acima) |
| `ZOME__EntraId__Enabled/TenantId/ClientId/AllowedEmailDomain` | SSO Entra directo (alternativa ao broker) |
| `ZOME__MaxRows`, `ZOME__StatementTimeoutSeconds`, `ZOME__RateLimitPerMinute` | limites |
| `ZOME__KnownProxies__N` / `ZOME__KnownNetworks__N` | só confiar em `X-Forwarded-*` do Traefik |

Segredos **nunca** no repositório: só variáveis de ambiente / `deploy/.env` (ignorado pelo git).

## Correr
```bash
dotnet build && dotnet test                     # guard, auth/config, admin, OAuth Broker (store em memoria + Entra falso; sem BD)

# desenvolvimento local, sem SSO (identidade fixa)
ASPNETCORE_ENVIRONMENT=Development ZOME__Mcp__RequireAuthentication=false ZOME__DevEmail=eu@zome.pt \
ZOME__ConnectionString="..." ZOME__SessionSecret="..." dotnet run --project src/ZomeMcp -- --http

# stdio (Claude Desktop / Claude Code local)
dotnet run --project src/ZomeMcp -- --stdio     # exige ZOME__DevEmail

# produção
cd deploy && cp .env.example .env && docker compose up -d --build
```
`GET /healthz` (sem auth); `/healthz?db=1` testa a ligação à BD.

## Estado de validação
- Compila; testes unitários passam; o servidor arranca e responde ao protocolo MCP (verificado localmente sem BD).
- **Ainda não testado contra uma instância SQL Server real**: scripts `sql/*.sql`, `acl.sp_open_session`, `SESSION_CONTEXT`, comportamento das views `sem` após o swap, ligação Entra real e `docker build`.
- **OAuth Broker**: testado só com store em memória e Entra falso (fluxo completo, segurança, limites). Não testado: `SqlOAuthStore` e `sql/18_mcp_oauth.sql` contra SQL Server real, `BrokerRoleCheck`, login com um tenant Entra real, e os clientes reais (ChatGPT / claude.ai).
