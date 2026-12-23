# TODO — o que falta fazer (por ti)

Estado: tudo o que dependia só de código está feito (ver `handover.md`). O que resta precisa de permissões que eu não tenho
(sysadmin no SQL Server, administrador do Entra, DNS/servidor de produção) ou de decisões tuas.
Ordem sugerida: faz os pontos 1 a 4 e avisa-me; eu troco o container para os logins novos e testo o isolamento por utilizador.

## 1. Logins no SQL Server (precisa de conta **sysadmin**)
- [ ] Correr `server/deploy/bootstrap_logins.local.sql` (SSMS). Cria `mcp_runtime_login` (leitura do MCP), `mcp_admin_login` (SPA) e `mcp_oauth_login` (broker) e põe-nos nos roles certos. As passwords já estão em `server/deploy/.env`.
- [ ] **Apagar** o `bootstrap_logins.local.sql` depois (tem passwords). O `.env` e `*.local.sql` estão no `.gitignore`.
- [ ] Trocar a password do `mcp_bot` (foi partilhada no chat) e, quando eu acabar, retirar-lhe o role `db_owner` ou desativar o login. Hoje é dono da BD `mcp` com `TRUSTWORTHY ON` e dono `sa`: equivale a poder escalar para sysadmin.

## 2. App no Entra ID (precisa de Application Administrator + Privileged Role Administrator, ou Global Admin)
- [ ] `scripts\entra\criar_app_broker.ps1 -TenantId <GUID do tenant Zome>` (primeiro com `-WhatIf`). Cria **uma** app (single tenant) com **um** redirect: `https://mcp.zome.pt/oauth/callback` (+ `http://localhost:8088/oauth/callback` para testes locais).
- [ ] Copiar o **secret** do ecrã (só aparece uma vez) e registar a data de expiração num lembrete.
- [ ] No portal: Enterprise applications > Zome MCP Broker > Properties > **Assignment required = No** (quem decide o acesso é a tabela `acl` do MCP).
- [ ] Preencher em `server/deploy/.env`: `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` e pôr `BROKER_ENABLED=true`.

## 3. Produção (`https://mcp.zome.pt/mcp`)
- [ ] DNS `mcp.zome.pt` para o servidor do Traefik; rede Docker `traefik` existente (o compose usa-a como `external`).
- [ ] `server/deploy/.env` no servidor (copiar de `.env.example`): `ZOME_CONNECTION_STRING`, `ZOME_ADMIN_CONNECTION_STRING`, `ZOME_BROKER_CONNECTION_STRING`, `ZOME_SESSION_SECRET` (o mesmo já gravado na BD via `acl.sp_set_secret`), `ENTRA_*`, `MCP_HOST=mcp.zome.pt`.
- [ ] A ligação ao SQL usa `Server=10.252.0.228\BISQL` (instância nomeada, precisa do SQL Browser/UDP 1434). Se o servidor de produção não o alcançar, usar `IP,porta` fixa (pedir ao DBA para fixar a porta da instância).
- [ ] `docker compose -f server/deploy/docker-compose.yml up -d --build` e ver `docker logs`.
- [ ] **`/admin` não tem login**: só deve ser acessível por rede interna. Confirmar `ADMIN_ALLOWED_NETWORKS` e `ZOME__KnownNetworks` (rede do Traefik) em produção; o Traefik **não** deve expor `/admin` à internet até haver login (ver ponto 6).

## 4. Testar com clientes reais (só depois de 1–3)
- [ ] claude.ai: Conectores > adicionar `https://mcp.zome.pt/mcp` > fazer login Microsoft.
- [ ] ChatGPT: conector MCP com o mesmo URL. (Confirma o URL de redirect que ele mostrar; a allowlist do broker aceita `claude.ai`, `claude.com`, `chatgpt.com`.)
- [ ] Testar com 3 utilizadores: um consultor (só vê o seu), um Hub Director (vê o hub) e um MASTER (vê tudo). Atribuir permissões na SPA.

## 5. Conteúdo
- [ ] **Decidir as regras para as 74 pessoas em `acessos_em_falta.csv`** (Staff 25, HOST 24, CEO 19, FAMA 6): hoje não têm permissões. Diz-me a regra por tipo (hub? master? só o seu?) e eu aplico. Individualmente atribuis na SPA.
- [ ] Confirmar que **BC** era o "bd" (no sistema não há tipo "BD"). Se não for, diz qual e corrijo.
- [ ] Rever as 5 pessoas de tipo Consultor e a conta de teste `Agent Leader Teste` que estão no hub Zome Internacional e por isso ficaram **MASTER** (regra tua). Revogar na SPA se não fizer sentido.
- [ ] SPA > **Manual e regras** > Business rules: "Carregar o texto base", rever e guardar (enquanto vazio o MCP usa o `instructions.md`).
- [ ] Preencher o **Manual de procedimentos**.
- [ ] Atribuir MASTER/HD/BG/staff a quem for preciso (SPA > Acessos). Hoje só existe 1 MASTER (tu).

## 6. Decisões em aberto
- [ ] Expor o email dos consultores ao LLM em `sem.utilizador`? (Hoje só está em `raw.utilizador`, que o MCP não lê.)
- [ ] Login Entra na SPA `/admin` (MSAL.js/PKCE ou sessão do broker) para deixar de depender só da rede. Sem isto, não expor.
- [ ] RLS nativa do SQL Server como 2.ª camada (hoje o isolamento é por views + `acl.fn_scope_*`).
- [ ] Teste canário automático pós-carga (um consultor de teste não pode ver dados de outro).
- [ ] Transformar a pasta num repositório git (não é um) e definir onde se guarda o `.env` de produção.

## 7. Notas
- ETL: automático (evento `ALTER DATABASE zombi SET MULTI_USER` → 10 s → carga). Para forçar: `INSERT etl.run_request(source) VALUES ('manual')` (corre no próximo minuto). Logs: SPA > Cargas de dados, ou `etl.v_etl_log`.
- Container local: `docker compose -f server/deploy/docker-compose.local.yml up -d --build` em `http://localhost:8088/admin`. Neste momento corre com o `mcp_bot` (passado por variável de ambiente, não está em ficheiros); depois do ponto 1 corre só com o `.env`.
- Colunas novas na origem entram como "novo - rever" e **não** são carregadas até as aprovares em `etl.column_manifest`.
