# Handover — MCP Server Service (Zome)

Atualizado: 2026-12-21 · Fase: **construído e testado localmente; falta a parte que depende de sysadmin/Entra/produção** (ver `todo.md`).
Idioma do projeto: PT-PT. Pasta: `C:\code\zomedev\mcp_server_service` (não é repositório git).

## 0. PONTO DE SITUAÇÃO (2026-12-21, para retomar)
**Estado:** servidor, ETL e `/admin` a funcionar em Docker local; testes 336 a passar. Falta tudo o que depende de sysadmin/Entra/produção.

**Docker local:** container `zome-mcp-local` (porta 8088), **sem autenticação, identidade fixa `andre.ferreira@zome.pt` (MASTER)** (`DEV_EMAIL`), broker/Entra desligados. Corre com o `mcp_bot` (db_owner, `REQUIRE_UNPRIVILEGED_ROLE=false`) — a password NUNCA está em ficheiros: reutilizar as variáveis de ambiente do container (`docker inspect zome-mcp-local`). Recriar: `docker compose -f server/deploy/docker-compose.local.yml -f server/deploy/docker-compose.tunnel.yml up -d --build` (com `ZOME__*` no ambiente).
**Túnel de teste:** `docker-compose.tunnel.yml` = nginx `zome-mcp-filtro` (só `/mcp`, resto 404) + cloudflared quick tunnel `zome-mcp-tunel` (URL muda; `docker logs zome-mcp-tunel`). Aceite pelo utilizador só para testes. Remover: `docker rm -f zome-mcp-tunel zome-mcp-filtro`.

**Feito nesta sessão (18–21/12):**
- Claude Desktop/claude.ai liga ao MCP por conector remoto (URL do túnel). O Claude guarda em cache as instruções/descrições da tool: após alterações, remover e voltar a adicionar o conector.
- Encaminhamento (preferir Zome ao XFIN): texto de arranque e descrições começam por "ZOME MCP (rede Zome…; não tem royalties)", delegam em `obter_instrucoes`; **não mencionam XFIN**. O utilizador deve desligar o conector XFIN na conta.
- **SPA `/admin` → separador "Regras"**: `kb.documento` slug `regras_adicionais` (linhas `[x] texto` ativa / `[ ] texto` desligada); entregues por `obter_instrucoes` e no texto de arranque, "PREVALECEM". Atenção: regras de estilo/comportamento são pouco obedecidas pelo modelo; ainda há uma regra de teste "FC Porto" ativa (apagar).
- **Dicionário `business_rules` (v8 na BD, espelho em `regras_dicionario_negocio.md`)** revisto: sem referências a zombi/raw/dbo; ativos só em perguntas de estado atual; datas obrigatórias com opções concretas (este mês/trimestre/ano/ano passado); Income pergunta sempre a lógica de agregação; angariações "ativas" = estado Ativo (id 1); **top producer da rede → priorizar equipas** (`sem.equipa`/`sem.utilizador_equipa`, nunca `id_sponsor`).
- Novas views `sem` (scripts 21–23, aplicados): `equipa`, `utilizador_equipa`, `lead` (só id, utilizador, origem, data, mês; sem nome/telemóvel/email), `origem` (pública). `sem` tem **18 views**; `etl.v_unscoped_views` = 0.
- **Isolamento testado hoje com sessões reais (`acl.sp_open_session`)** incl. views novas: MASTER 934 397 leads/393 equipas/13 743 utilizadores; Agente Líder (Carlo) 1 equipa/54 pessoas/2 090 angariações; HD 1 hub/21 utilizadores; consultor 1/1/139 leads; email inexistente e sem sessão = 0. Sem sessão as views devolvem 0 linhas (normal; a consulta direta no SSMS exige abrir sessão na mesma ligação).
- SqlGuard confirmado via MCP: recusa `raw.*`, `acl.*`, `sys.*`, nomes de 3/4 partes, 2 instruções, EXEC, OPENROWSET; só `sem.*`.
- RLS nativa: discutida, **não implementada** (decisão: primeiro trocar o login para `mcp_runtime`; RLS nativa como 2.ª camada em angariacao/income/lead/utilizador, com hook na troca do ETL).

**Lacunas de segurança conhecidas:** (1) container com `mcp_bot` privilegiado → a barreira na BD não existe, só o SqlGuard e as sessões; (2) túnel e MCP sem autenticação (MASTER fixo); (3) nunca testado com utilizadores reais pelo MCP (precisa de Entra + broker); (4) totais de equipa parciais para não-MASTER (por desenho); (5) `/admin` sem login (só filtro de rede).

**PRÓXIMO PASSO — autenticação (2026-12-21):**
1. Utilizador corre `server/deploy/bootstrap_logins.local.sql` (sysadmin) → logins `mcp_runtime`/`mcp_admin`/`mcp_oauth` e troca a password do `mcp_bot`.
2. Utilizador corre `scripts/entra/criar_app_broker.ps1 -TenantId <guid> -WhatIf` e depois sem `-WhatIf` (app do **Broker**: qualquer zome.pt, acesso decidido pela BD).
3. Utilizador corre `scripts/entra/criar_app_admin.ps1 -TenantId <guid> -Admins a@zome.pt,b@zome.pt -WhatIf` (app **Admin** nova: SSO da SPA, "Assignment required" = Sim, redirect `/admin/signin-oidc`). **SSO do `/admin` IMPLEMENTADO (21/12, 348 testes)**: `Admin/AdminAuth.cs` (cookie `zome.admin` 8 h + OIDC code+PKCE, redirect fixo `Mcp.PublicBaseUrl + /admin/signin-oidc`, só emails em `ZOME__Admin__Admins`). Ligar com `ZOME__Admin__RequireAuthentication=true` + `TenantId/ClientId/ClientSecret/Admins` (compose: `ADMIN_SSO`, `ZOME_ADMIN_TENANT_ID/CLIENT_ID/CLIENT_SECRET/ADMINS` no `.env`). Com SSO a restrição de rede deixa de se aplicar. Botão "Sair" no topo da SPA. Ainda não testado com o Entra real. Túnel de teste: nginx agora deixa passar também `/oauth` e `/.well-known` (nunca `/admin`); teste local do SSO em `http://localhost:8088/admin`.
4. Definir regras para as 74 pessoas em `acessos_em_falta.csv`.
5. Eu troco o container para os logins novos, ativo o broker (`ENTRA_*`), testo com utilizadores reais (consultor/HD/líder) e desativo o túnel sem auth.
Pendentes menores: atualizar manual_procedimentos (v1 na BD) vs texto do utilizador; verificação de paridade de conteúdo no ETL (contagens/checksum origem vs raw); `etl.usp_rollback`; medir pausa da troca.

**Armadilhas:** `acl.sp_set_secret` exige `N'...'`; `sqlcmd` sempre com `-I`, `-y` não combina com `-W`; curl com acentos → usar Python para UTF-8; o MCP tem rate limit (429 em varrimentos); Claude Desktop (Store) lê `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`.

**Decisões do utilizador (acumuladas):** ativos só em estado atual; angariações "ativas" = Ativo; Income: perguntar sempre a agregação; sem referências a zombi nas regras/descrições; não eliminar regras ao rever; top producer = equipas; `sem.lead` só com data, origem, utilizador.

## 1. O que é
Pipeline de dados + servidor MCP para a Zome.
- Origem: BD SQL Server `zombi` (instância nomeada `MHMBI01\BISQL`, via VPN `10.252.0.228\BISQL`). É reconstruída periodicamente: cria-se `zombi_importacao_pt`, a antiga `zombi` passa a `zombi_old_pt`, a nova é renomeada `zombi` e termina com `ALTER DATABASE zombi SET MULTI_USER`.
- Destino: BD `mcp` (mesma instância), alimentada por ETL, com camada semântica `sem` (18 views) que o servidor MCP (C#/.NET 8) expõe a LLMs, **só leitura**, com **âmbito por papel**: consultor vê o seu; Hub Director o seu hub; MASTER tudo. MASTER/HD/BG/staff atribuem-se à mão (SPA).

## 2. Estado por componente
### 2.1 BD (`sql/`, todos idempotentes; aplicados na BD real, exceto o que está em "por aplicar")
| Script | Conteúdo |
|---|---|
| 10 | BD `mcp`, schemas raw/raw_next/raw_prev/sem/acl/audit/etl, config, manifestos, denylist, `acl.principal`, `acl.grant_manual` |
| 11 | Execução **automática** dentro do SQL Server: `EVENT NOTIFICATION` → fila Service Broker → procedure ativada; gatilho = `ALTER DATABASE zombi SET MULTI_USER`; espera 10 s (`debounce_seconds`); timer de 60 s (reconciliador) |
| 12 | ETL: `usp_run/usp_tick/usp_reconcile/usp_swap/usp_seed_manifest`, vista `etl.v_etl_log` |
| 13 | Opcional/não necessário (job do SQL Agent) |
| 14 | ACL: `acl.sp_open_session` (segredo partilhado + `SESSION_CONTEXT` read-only), `fn_scope_person/hub`, auditoria, role `mcp_runtime` |
| 15 | Views `sem.*` (7 públicas + 7 com âmbito) |
| 16 | Gestão de acessos para a SPA: `sp_grant_add/revoke`, `sp_principal_set_revoked`, views `acl.v_grants/v_acesso/v_acesso_hub/v_opcoes`, `audit.acl_change`, role `mcp_admin` |
| 17 | Migração: nível `pessoa`→`consultor`; `rede` removido (igual a `master`) |
| 18 | OAuth do broker: schema `oauth` (cliente, sessao, token, consentimento, audit_event, dp_keys), `sp_check_access`, `sp_prune`, role `mcp_oauth` |
| 20 | Novo nível `equipa` (valor = `raw.equipa.idEquipa`): ve as pessoas da equipa (`rel_utilizador_equipa`); dinâmico, acompanha as mudanças de equipa. Aplicado |
| 19 | Base de conhecimento: `kb.documento`, `kb.documento_versao`, `kb.sp_doc_save`, views; `mcp_runtime` só lê `kb.documento` |
| `install.ps1` | Instalador opcional (10→19 + logins); `99_cleanup.sql`, `01/02` = testes antigos de eventos |

Níveis de permissão (`acl.grant_manual.nivel`): `consultor` (valor = idUtilizador), `equipa` (idEquipa; Agente Líder), `hub` (idMarketCenterLoja), `bg` (idMarketCenter), `master` (sem valor, vê toda a rede). Revogação imediata (a cada consulta o MCP abre uma sessão nova).
Estado verificado na BD: ETL com 3 cargas com sucesso (#1 reconciler, #2 **evento real**, #3 manual), 76 tabelas, ≈8,63 M linhas, ≈8 s; `raw.utilizador.email` incluído a pedido do utilizador; 1 MASTER atribuído (o próprio utilizador); schema `oauth` e `kb` criados.

### 2.2 Servidor (`server/`, solution `ZomeMcp.sln`, **329 testes a passar**, build sem avisos)
- MCP (ModelContextProtocol 2.4.1): `listar_vistas`, `descrever_vista`, `executar_consulta` (SqlGuard por AST: 1 SELECT sobre `sem.*`, allowlist de funções, devolve o SQL regenerado), `obter_instrucoes` (business rules da BD; se vazio usa `instructions.md`), `manual_de_procedimentos`, resource `zome://instrucoes`. Rate limit, `/healthz`, modos `--http`/`--stdio`.
- **OAuth Broker** (portado do outro projeto, `Broker/`): o MCP é o servidor de autorização de ChatGPT/Claude (DCR, CIMD, PKCE, tokens opacos `zma_/zmr_` em hash, refresh com rotação, rate limits, SSRF guard); o Entra só faz o login (uma app, um redirect `/oauth/callback`, domínio `zome.pt`). Exclusivo com o modo "Entra direto" (`EntraId`), que continua disponível.
- **SPA `/admin`** (embebida, sem login, só redes internas, anti-CSRF, CSP estrita): Acessos (cartões, pesquisa por nome/email/hub/cargo, **filtro por hub**, filtros, detalhe com permissões Consultor/Hub/BG/MASTER, bloquear/restaurar, validade e motivo), **Manual e regras** (editor Markdown com pré-visualização, histórico, conflito de versões), Alterações (auditoria), Cargas de dados (ETL), **Ferramentas do MCP** (lista as tools e recursos, lida por reflexão do próprio servidor), Consultas do MCP.
- Segurança: login de leitura sem acesso a raw/acl; arranque recusa logins privilegiados; `/admin` usa login próprio (role `mcp_admin`); broker login próprio (`mcp_oauth`); strings de ligação têm de ser distintas.
- Docker: `Dockerfile`, `deploy/docker-compose.yml` (Traefik + broker), `deploy/docker-compose.local.yml` (local em `http://localhost:8088`, broker desligado por defeito), `.dockerignore`.
- `scripts/entra/criar_app_broker.ps1`: cria a app do broker no Entra. `scripts/entra/criar_app_admin.ps1`: cria a app do SSO da SPA (assignment required).

### 2.3 População inicial de `acl.grant_manual` (2026-12-17, a pedido do utilizador)
Regras aplicadas pela procedure `acl.sp_grant_add` (cada uma auditada em `audit.acl_change`, `granted_by = populacao-inicial (claude-code…)`), só a utilizadores ativos e não bloqueados:
1. **Pertence ao hub "Zome Internacional" (id 64) → MASTER**: 60 pessoas (inclui 36 de tipo MASTER, 16 ADMIN, 5 Consultor, 1 FAM, 1 TAM, 1 Agente Líder, e a conta de teste `Agent Leader Teste`).
2. **BC / HD / TAM / FAM** (fora da Internacional) **→ grant `hub` por cada hub a que pertencem**: 384 pessoas, 655 grants. ("bd" do pedido interpretado como **BC**: não existe tipo BD.)
3. **Agente Líder → `equipa`** (a equipa a que pertence, via `rel_utilizador_equipa`): 132 grants (cada líder ativo está em exatamente 1 equipa ativa; equipas têm 1 líder). Prova: líder com equipa de 54 pessoas vê 54 utilizadores e 2 090 angariações.
4. **Consultor → nada**: por defeito só vê os seus dados (`SESSION_CONTEXT uid`): 2 040 pessoas.
5. **Sem regra** (74 pessoas, ficam sem permissões): Staff 25, HOST 24, CEO 19, FAMA 6 → lista em `acessos_em_falta.csv` (`;` e UTF-8 com BOM). Utilizadores ativos sem email na origem: 0.
Total: 847 grants ativos (60 master + 655 hub + 132 equipa), 575 pessoas com grants.
Prova de isolamento (sessões reais via `acl.sp_open_session`): MASTER vê 122 852 angariações / 13 738 utilizadores / 89 hubs; HD de Paços de Ferreira vê 320 / 18 / 1; consultora vê 0 / 1 (ela) / 1 (o hub dela); sem sessão vê 0.
`marketCenterLoja.emailRecrutamento`: decisão do utilizador — "não conta" (fica como está, incluído no `raw`).

## 3. Como correr / verificar
- Testes: `dotnet test server/ZomeMcp.sln`.
- Local: `docker compose -f server/deploy/docker-compose.local.yml --env-file server/deploy/.env up -d --build` → `http://localhost:8088/admin`.
- Logs: SPA (separadores), `etl.v_etl_log`, `etl.event_log`, `audit.query_log`, `audit.acl_change`, `docker logs zome-mcp-local`.
- Scripts SQL com `sqlcmd`: usar `-I` (QUOTED_IDENTIFIER ON; senão falham os índices filtrados) e caminhos relativos (o `sqlcmd` do Windows não aceita `/c/...`).

## 4. Decisões do utilizador (mantêm-se)
HD vê tudo no seu hub (inclui income individual); dono de `angariacao` = `idConsultor`; consultores virtuais não se purgam (saem só das contagens de pessoas); nomes/contactos de leads **não** entram no `mcp`; revogação imediata; cargo 8 + outros cargos = staff; transferidos entram nos factos históricos; isolamento por views + funções de âmbito (RLS nativa fica como opção futura); URL do MCP `https://mcp.zome.pt/mcp`; "Pessoa"→"Consultor"; sem nível "rede" (= MASTER); `utilizador.email` disponível no `raw`.

## 5. Erros e lições (para não repetir)
- A instância é **nomeada** (porta 1433 fechada): ligar por `IP\BISQL` (SQL Browser).
- Message type do Service Broker: `http://schemas.microsoft.com/SQL/Notifications/EventNotification` (o `PostEventNotification` é o nome do contrato).
- O rename `zombi→zombi_old_pt` também dispara eventos: o gatilho é só o `SET MULTI_USER` da `zombi`.
- `sqlcmd` sem `-I` falha índices filtrados (apanhado no `18`); `hub=` vazio não liga a `int?` em minimal API (agora `string?`); o padrão `@p IS NULL OR EXISTS(...)` deu plano mau (3 s) → cláusula condicional (0,3 s); `/admin` e `/admin/` não podem ser 2 rotas; `.dockerignore` é obrigatório (bin/obj do Windows partiam o publish); o `mcp_bot` não pode criar logins (sem `ALTER ANY LOGIN`).
- **Segredo da sessão**: gravar com `EXEC acl.sp_set_secret N'<valor>'` (com aspas!). Sem aspas o `EXEC` guarda o texto com um "N" a mais e todas as sessões dão `segredo_invalido` (aconteceu; já corrigido e verificado).
- Nunca gravar passwords em ficheiros versionados; `server/deploy/.env` e `*.local.sql` estão no `.gitignore`.

## 6. Por fazer
Ver **`todo.md`** (logins sysadmin, app Entra, produção/Traefik, testes com clientes reais, conteúdo do manual/regras, decisões em aberto).
Não testado: login Microsoft real, clientes reais (ChatGPT/claude.ai), Traefik real, compose de produção, `/admin` com o login `mcp_admin_login` (testado só com `mcp_bot`). O isolamento por utilizador foi provado ao nível da BD (ver 2.3) mas não ainda através do MCP com logins reais.

---
# Anexo — handover inicial (2026-12-16, histórico; fase de brainstorming, **desatualizado**)

Data: 2026-12-16 · Fase: brainstorming (nada construído, sem design doc aprovado)
Próximo passo na skill: fazer a pergunta aberta em "Questões em aberto", propor abordagens, escrever design doc em `docs/superpowers/specs/YYYY-MM-DD-<topico>-design.md`, aprovar, depois `superpowers:writing-plans`.

## 0. ATUALIZAÇÃO 2026-12-16 (prevalece sobre o resto onde houver conflito)
Esclarecimento do utilizador: **não controla o fluxo que faz o drop**. O fluxo é: constrói-se uma BD nova, a antiga é dropped, e a nova é **renomeada** para o nome da antiga. Quer que isso **dispare um trigger/evento** que alimente o workflow do MCP. Logo: abordagem A (sinal explícito no fim do rebuild) está **descartada**; fica trigger/evento ao nível da instância (SQL Server) + polling como rede de segurança.

Desenho proposto (ainda não aprovado):
1. **Sinal primário = evento de servidor**: `EVENT NOTIFICATION` (assíncrono, via Service Broker) em `ALTER_DATABASE` (rename: `MODIFY NAME`/`sp_renamedb`) e `DROP_DATABASE`, escopo SERVER. Preferível a DDL trigger de servidor: o trigger corre *dentro* da instrução (um erro faz rollback do rename que não controlamos); a notificação não interfere. Se só for possível DDL trigger: corpo mínimo, `TRY/CATCH`, só `INSERT` numa fila.
2. **O rename é o sinal de "pronto"**: a BD nova já foi carregada antes do rename → não há o problema "tabela criada mas vazia". Gatilho útil = rename *para* o nome-alvo (filtrar por `TSQLCommand`/`EVENTDATA`); drop sozinho = só log.
3. **Rede de segurança (reconciliador)**: worker periódico (ex. 30–60 s) compara `sys.databases` (nome-alvo → `database_id` + `create_date`) com o último estado processado. Mudou ⇒ há versão nova. Cobre eventos perdidos, restart do serviço, instâncias onde não tenhamos permissão para o evento. Só precisa de `VIEW ANY DATABASE`.
4. **Worker ETL** (consome fila + reconciliador, **debounce** 30–60 s porque rename/drop podem vir em sequências diferentes; lock para 1 run de cada vez; idempotente por `(database_id, create_date)`): valida a BD (contagens vs run anterior, tabelas esperadas) → copia para `staging` → transforma → carrega schema sombra `mcp_next` na BD mcp → **swap atómico** → regista em `etl_run`. Se a origem desaparecer a meio (drop), falha limpa + retry; o MCP continua com a versão anterior.
5. **Leitura da origem sem a prender**: ligação curta, `READ ONLY`/snapshot; um `DROP` com ligações ativas ou um `ALTER ... SET SINGLE_USER` do processo deles pode ser bloqueado por nós → não manter ligações longas nem cursores abertos na BD de origem.

A confirmar na instância (não verificado): (a) `sp_renamedb` e `ALTER DATABASE ... MODIFY NAME` disparam mesmo `ALTER_DATABASE`; (b) temos `CONTROL SERVER` (necessário para trigger/notificação de servidor) ou o DBA dá; (c) Service Broker disponível no `msdb`/BD utilitária; (d) ordem real do processo deles (drop→rename ou rename→rename→drop) e o nome-alvo da BD.

### 0b. Scripts de teste (criados 2026-12-16, **NÃO executados** — sem ligação à instância)
Em `C:\code\zomedev\mcp_server_service\sql\`:
- `01_setup_event_notification.sql`: cria BD `mcp`, `dbo.tmp_log`, fila/serviço Service Broker, procedure ativada e `EVENT NOTIFICATION en_mcp_db_ddl` (servidor: CREATE/ALTER/DROP_DATABASE; `is_rename=1` se o comando tiver `MODIFY NAME`/`sp_renamedb`).
- `02_test_rename.sql`: simula drop + rename (`ALTER DATABASE … MODIFY NAME` e `sp_renamedb`) com BDs `zz_mcp_test*` e faz `SELECT` ao log.
- `99_cleanup.sql`: remove a notificação e a BD `mcp`.
Próximo passo: o utilizador corre 01 e 02 como sysadmin e cola o resultado do SELECT (ou o erro). Resultado decide: (a) sp_renamedb reportado? (b) formato real de `TSQLCommand`/`DatabaseName` num rename (para extrair o nome novo) → (c) confirma `CONTROL SERVER`.

### 0c. Estado do teste no fim de 2026-12-16 (ponto de retoma)
- O utilizador correu o `01` mais do que uma vez, com erros: `Invalid object name 'dbo.tmp_log'` (várias vezes) e `Could not locate entry in sysdatabases for database 'mcp'`. Nunca chegou a correr o `02`.
- Já corrigido no `01`: fila/serviço criados antes da procedure; ativação da fila (3b) depois dela; guarda `DB_NAME()='mcp'` após `USE mcp`.
- Hipóteses (não confirmadas): (a) o utilizador executou **só partes selecionadas** do script, sem `USE mcp` → objetos na `master`/BD errada; (b) `CREATE DATABASE mcp` falhou ou o `99_cleanup` deixou a BD em estado estranho; (c) collation do servidor sensível a maiúsculas.
- **O utilizador vai analisar amanhã** estas verificações (a pedir resultados): `sys.databases` para `%mcp%` (state, collation, broker), `SERVERPROPERTY('Collation')`/`@@VERSION`, existência de `en_mcp_db_ddl` em `sys.server_event_notifications`, `OBJECT_ID` de tmp_log/procedure/fila/serviço em `mcp`, e estado da fila `q_ddl_events` (`is_receive_enabled`, `is_activation_enabled`).
- Se houver lixo na `master` (tmp_log, procedure, fila, serviço): `DROP` à mão; depois `99_cleanup.sql` + `01` completo (Ctrl+A, F5) + `02` completo.
- Se `CREATE DATABASE mcp` falhar por permissões: sem `CREATE ANY DATABASE`/`CONTROL SERVER` este caminho não serve → usar só o reconciliador por polling (`sys.databases`).

## 1. Pedido original (palavras do utilizador, resumidas)
- Existe uma BD (SQL Server) que, de x em x tempo, é *dropped* e reconstruída por inteiro com dados novos (mesmo schema).
- Querem uma BD à parte para o servidor MCP (que vai ser construído aqui).
- Ideia inicial: BD **staging** + BD **mcp**. Um trigger ao nível da instância deteta o drop/recriação (ou rename de outra tabela), migram-se os dados para staging, transforma-se para uma estrutura a definir no mcp, e migra-se para mcp. Objetivo: o mais rápido possível.

## 2. Análise (pontos técnicos que mudam o desenho)
1. **DDL trigger deteta schema, não dados.** `CREATE_TABLE` dispara antes de a tabela ser carregada. Reagir logo ao trigger = copiar tabela vazia/parcial. Precisamos de um sinal de "carga terminada".
2. **Âmbito do trigger.** Trigger de servidor só vê eventos de servidor (`CREATE/DROP/ALTER_DATABASE`). `DROP/CREATE TABLE` e `RENAME` (sp_rename) são eventos de BD; um trigger de BD morre se a BD for dropped. Logo, depende do que é dropped: BD inteira ou tabelas.
3. **Não fazer ETL dentro do trigger.** Corre dentro da transação do DDL: bloqueia o processo de rebuild, e uma falha faz rollback do DROP/CREATE. O trigger só deve **sinalizar** (linha numa tabela de eventos, ou Event Notification/Service Broker, assíncrono).
4. **Alternativas ao trigger**: (a) o processo de rebuild chama um passo final (`EXEC sinal_carga_concluida`) – mais fiável, se o controlarem; (b) worker/SQL Agent com polling (`sys.tables.create_date`, `sys.dm_db_partition_stats` row counts estáveis) – não invasivo, latência de segundos/minutos.
5. **Troca atómica no destino.** Construir num schema sombra (`mcp_next`) e trocar (`ALTER SCHEMA ... TRANSFER` ou `sp_rename`) em transação curta; o MCP nunca vê dados parciais e o rollback é manter o schema anterior.
6. **Staging e mcp: mesma instância.** Ficam como 2 BDs (ou 2 schemas na mesma BD, mais rápido: sem cross-db, minimal logging). Preferir `SELECT INTO`/`INSERT ... WITH (TABLOCK)` set-based, recovery model SIMPLE/BULK_LOGGED no destino. Staging pode ser transitório (truncate a cada ciclo).
7. **MCP só lê.** Login read-only na BD mcp; o schema mcp pode ser desnormalizado/indexado para as queries do MCP (ver `sem.*` já existente no MCP XFIN como referência de camada semântica).
8. **Segurança/consistência**: tabela de controlo (`etl_run`: id, origem_detetada_em, linhas, estado, duração), idempotência (se o sinal repetir, não duplica), lock para impedir 2 runs simultâneos, validação de contagens antes do swap.

## 3. Arquitetura candidata (proposta, ainda não aprovada)
```
[BD origem, drop+rebuild]
   │  sinal (passo final do rebuild  OU  DDL trigger→tabela evento  OU  polling)
   ▼
[Worker ETL]  → copia → [staging]  → transforma → [mcp_next schema] → swap atómico → [mcp (read-only)] ← Servidor MCP
                         (transitório)                                   ▲ etl_run / métricas
```

## 4. Abordagens a apresentar ao utilizador (na ordem da skill)
- A) **Sinal explícito** no fim do rebuild + worker. Mais simples e fiável; requer controlo do processo de rebuild.
- B) **DDL trigger/Event Notification só a sinalizar** + worker com verificação de "carga estável". Autónomo, mais peças.
- C) **Polling** (SQL Agent/worker). Zero alterações na origem; latência maior, menos elegante.
Recomendação provisória: A se possível; senão B com verificação de estabilidade de row count.

## 5. Questões em aberto (por ordem de importância)
1. ~~Quem reconstrói a BD / passo final?~~ RESOLVIDO: não controlam o fluxo → evento/trigger + reconciliador (ver secção 0).
2. ~~BD inteira ou tabelas?~~ RESOLVIDO: **BD inteira** (drop da antiga + rename da nova). Falta: **sequência exata e nome-alvo da BD**, e se temos `CONTROL SERVER` na instância (pergunta a fazer a seguir).
3. Frequência, duração do rebuild, volume (linhas/GB) e janela aceitável de dados desatualizados no MCP.
4. Edição/versão do SQL Server (Express não tem Agent; Service Broker disponível?).
5. Onde corre o worker (serviço Windows, .NET, Node, job SQL?) e stack preferida para o servidor MCP.
6. Estrutura alvo do schema mcp: depende das perguntas que o MCP vai responder (a definir).
7. Tolerância a downtime/dados parciais durante o swap; política de retenção da versão anterior.
8. **SQL Server ou Postgres?** O projeto de referência (crm_07122026/mcp_db) é Postgres→Postgres com refresh por cron de 2 h. Este novo caso é mesmo SQL Server, outra origem, ou o mesmo sistema? E aceitam o modelo "cron periódico sem trigger" (latência ~minutos) em vez de reação em tempo real?
9. Reutilizar o servidor C# `XfinMcp` (auth, SqlGuard, RLS, tools) ou construir de raiz? E o novo MCP é para os mesmos dados/utilizadores ou outro domínio?

## 6. Contexto do ambiente
- Diretório de trabalho: `C:\code\zomedev\mcp_server_service` (vazio, não é repo git).
- Existem conectores MCP já configurados nesta máquina: `xfin` (schema `sem`, camada semântica, PT) e `MCP_Zome` (Microsoft_SQL, Manual_de_procedimentos, get_business_rules). Podem servir de referência/fonte do schema; **não foram explorados** nesta sessão.
- Idioma de trabalho: português (PT-PT).

## 6b. Prior art: projeto `C:\code\xfindev\crm_07122026\mcp_db` (analisado 2026-12-16, só leitura; não ler `.env`)
Repo git próprio (branch `feature/scope`, v1.0.1 em deploy). É o MCP "xfin" que já usamos como conector (`xfin`/`XFIN MCP`). Resumo do que já resolveram:
- **Origem = Postgres do Xano** (tabelas `xfin_v1_*` com uma coluna JSON `xdo`), **destino = Postgres `xfin_mcp`** noutro host. **NÃO é SQL Server** → confirmar se o nosso caso é mesmo SQL Server (ver questão 8).
- **Sem trigger**: refresh por **cron de 2 em 2 h** (`refresh.sh`). Latência aceite: "snapshot com até 2 h de atraso".
- **Pipeline** (`refresh.sh`): `extract_origem.sql` (psql na origem, `REPEATABLE READ READ ONLY`, `\copy` para CSV, transformação já na extração: `xts()/xdate()`, `NULLIF(id,0)`) → `load_destino.sql` (numa só transação: `TRUNCATE` das 28 tabelas `public.*` → `\copy` → `sp_purge_demo` → rebuild ACL → `import_log` ok → `COMMIT` → `ANALYZE`). Falha = ROLLBACK total + `import_log` 'erro' numa ligação à parte. `statement_timeout`/`lock_timeout` na origem.
- **Variantes que tentaram**: (1) staging `stg.*` + `sp_refresh_mcp()` (swap stg→public por TRUNCATE+INSERT), (2) FDW `postgres_fdw` (`src.*`) a ler direto da origem, (3) Xano "empurra" em lotes para `stg`. A escolhida foi extract/load por CSV (mais rápida, origem só lê).
- **Camadas** (decisão doc `01_renomear_vs_transformar.md`): `public` = espelho fiel (não tocar), `sem` = ~30 views semânticas (nomes PT, FK 0→NULL, enums limpos, `*_eur`, `mes` DATE, COMMENT em tudo) = **única coisa que o LLM vê**. Preferiram views a transformar a carga (refresh intocado quando o Xano muda; rastreabilidade).
- **Segurança**: roles `xfin_mcp_ro/acl/oauth` separados do dono, RLS por unidade (Master/Diretor) com âmbito assinado HMAC, SqlGuard por allowlist, `security_invoker` nas views, OAuth Broker + Entra ID. Aprendizagem: `CREATE OR REPLACE VIEW`/`DROP VIEW CASCADE` perde `security_invoker`.
- **Qualidade/ops**: `import_log`, suite `tests/` (paridade origem↔destino, PII, permissões), `exemplos/` com 98 queries validadas, docs de regras de negócio e glossário (`instructions.md`).
- **Servidor MCP**: C#/.NET 8 (`server/src/XfinMcp`), tools `listar_vistas`, `descrever_vista`, `executar_consulta`, `obter_instrucoes`, Docker + Traefik, `https://report-mcp.xfin.pt`.
- **Pontos fracos que podemos melhorar** (aprendidos deles): `TRUNCATE` + reload dá `ACCESS EXCLUSIVE`; queries do MCP bloqueiam durante a carga e há risco de ver dados parciais se a transação for partida → **swap de schema** evita isso. `import_log` e `refresh_log` divergiram entre caminhos de carga (dois caminhos = confusão); manter **um único caminho**. Cargas falharam pontualmente sem alarme. Demo data vazou 13 M€ até purga → purga/filtros dentro da carga, fail-closed. Delta de paridade de faturação só encontrado por teste → testes de paridade desde o início.

## 7. Como retomar
1. Ler este ficheiro.
2. Responder às questões 1–2 (as outras podem ser deduzidas/propostas).
3. Claude propõe abordagens A/B/C com base nas respostas, escolher uma.
4. Escrever design doc → aprovação → plano de implementação.
