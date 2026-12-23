/*
  18_mcp_oauth.sql   (executar DEPOIS do 14 e do 16; idempotente)
  Schema [oauth] do OAuth Broker do MCP (o MCP e o Authorization Server dos clientes ChatGPT/Claude; o Entra so faz o login):
      oauth.cliente         : clientes OAuth (CIMD: client_id = URL; DCR: id emitido; static: pre-registado). redirect_uris exactos (JSON)
      oauth.sessao          : autorizacao concedida por um utilizador a um cliente (cadeia de refresh); expira_em = limite absoluto
      oauth.token           : codes (60 s, uso unico), access e refresh tokens (rotacao). So o hash SHA-256 (varbinary(32)), nunca o token
      oauth.consentimento   : consentimento lembrado por (utilizador, cliente)
      oauth.audit_event     : auditoria (sem tokens, codes, state nem emails; so hashes curtos de IP)
      oauth.dp_keys         : chaves do ASP.NET DataProtection (cookies/antiforgery), partilhadas entre instancias. Em claro: protege-as o role/schema
      oauth.sp_check_access : (EXECUTE AS OWNER) email -> existe um acl.principal ativo e nao revogado? E a unica ligacao do role ao schema acl
      oauth.sp_prune        : limpeza periodica (uma instancia de cada vez: sp_getapplock)
      oauth.sp_revogar_sessoes / oauth.sp_bloquear_cliente : runbook (so dono; sem GRANT ao role)
      role mcp_oauth        : DML so em [oauth] + EXEC de sp_check_access e sp_prune; DENY em raw/sem/acl/etl/audit e nos restantes schemas
  Todas as datas sao UTC (datetime2(3), SYSUTCDATETIME()). O servidor MCP liga-se com um login PROPRIO (ZOME__Broker__ConnectionString),
  distinto do de leitura (mcp_runtime) e do de admin (mcp_admin); o arranque recusa o login se for sysadmin/db_owner ou ler raw/sem/acl.
  O login e o user do role criam-se a mao (exemplo no fim); a criacao do login exige sysadmin.
*/
USE mcp;
GO
SET QUOTED_IDENTIFIER ON;   -- necessario para indices filtrados (o sqlcmd arranca com OFF)
SET ANSI_NULLS ON;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- 1) Schema -------------------------------------------------------------------------------------------------
IF SCHEMA_ID(N'oauth') IS NULL EXEC (N'CREATE SCHEMA oauth AUTHORIZATION dbo');
GO

-- 2) Tabelas ------------------------------------------------------------------------------------------------
-- client_id: ASCII, comparacao BINARIA (exacta, sensivel a maiusculas): o URL do CIMD nao se normaliza
IF OBJECT_ID(N'oauth.cliente', N'U') IS NULL
CREATE TABLE oauth.cliente (
    client_id      varchar(512) COLLATE Latin1_General_100_BIN2 NOT NULL CONSTRAINT PK_oauth_cliente PRIMARY KEY,
    origem         varchar(10)   NOT NULL CONSTRAINT CK_oauth_cliente_origem CHECK (origem IN ('cimd','dcr','static')),
    client_name    nvarchar(200) NULL,                                   -- indicado pelo cliente: NAO verificado, nunca usado para decidir
    redirect_uris  nvarchar(max) NOT NULL CONSTRAINT CK_oauth_cliente_redirects CHECK (ISJSON(redirect_uris) = 1),   -- array JSON de 1 a 10 URLs https exactos
    auth_method    varchar(30)   NOT NULL CONSTRAINT DF_oauth_cliente_auth DEFAULT ('none'),
    doc_sha256     varchar(64)   NULL,
    doc_obtido_em  datetime2(3)  NULL,
    doc_expira_em  datetime2(3)  NULL,
    bloqueado      bit           NOT NULL CONSTRAINT DF_oauth_cliente_bloq DEFAULT (0),
    ip_hash        varchar(32)   NULL,                                   -- hash do IP que registou (DCR): so para limites de abuso
    criado_em      datetime2(3)  NOT NULL CONSTRAINT DF_oauth_cliente_criado DEFAULT (SYSUTCDATETIME()),
    usado_em       datetime2(3)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_cliente_origem_criado' AND object_id = OBJECT_ID(N'oauth.cliente'))
    CREATE INDEX ix_oauth_cliente_origem_criado ON oauth.cliente (origem, criado_em);
GO

-- Sessao = autorizacao concedida por um utilizador a um cliente (cadeia de refresh).
IF OBJECT_ID(N'oauth.sessao', N'U') IS NULL
CREATE TABLE oauth.sessao (
    id               uniqueidentifier NOT NULL CONSTRAINT PK_oauth_sessao PRIMARY KEY CONSTRAINT DF_oauth_sessao_id DEFAULT (NEWID()),
    client_id        varchar(512) COLLATE Latin1_General_100_BIN2 NOT NULL CONSTRAINT FK_oauth_sessao_cliente REFERENCES oauth.cliente(client_id) ON DELETE CASCADE,
    subject_oid      uniqueidentifier NOT NULL,
    tid              uniqueidentifier NOT NULL,
    email            nvarchar(320) NOT NULL,                             -- minusculas; usado so para oauth.sp_check_access (nunca em logs)
    resource         nvarchar(512) NOT NULL,
    scope            nvarchar(200) NOT NULL,
    criada_em        datetime2(3)  NOT NULL CONSTRAINT DF_oauth_sessao_criada DEFAULT (SYSUTCDATETIME()),
    expira_em        datetime2(3)  NOT NULL,
    revogada_em      datetime2(3)  NULL,
    revogada_motivo  nvarchar(100) NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_sessao_subject' AND object_id = OBJECT_ID(N'oauth.sessao'))
    CREATE INDEX ix_oauth_sessao_subject ON oauth.sessao (subject_oid) WHERE revogada_em IS NULL;
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_sessao_client' AND object_id = OBJECT_ID(N'oauth.sessao'))
    CREATE INDEX ix_oauth_sessao_client ON oauth.sessao (client_id);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_sessao_expira' AND object_id = OBJECT_ID(N'oauth.sessao'))
    CREATE INDEX ix_oauth_sessao_expira ON oauth.sessao (expira_em);
GO

-- Codes (60 s, uso unico), access tokens e refresh tokens (rotacao). So o hash SHA-256.
IF OBJECT_ID(N'oauth.token', N'U') IS NULL
CREATE TABLE oauth.token (
    hash            varbinary(32) NOT NULL CONSTRAINT PK_oauth_token PRIMARY KEY CONSTRAINT CK_oauth_token_hash CHECK (DATALENGTH(hash) = 32),
    tipo            varchar(10)   NOT NULL CONSTRAINT CK_oauth_token_tipo CHECK (tipo IN ('code','access','refresh')),
    sessao_id       uniqueidentifier NOT NULL CONSTRAINT FK_oauth_token_sessao REFERENCES oauth.sessao(id) ON DELETE CASCADE,
    criado_em       datetime2(3)  NOT NULL CONSTRAINT DF_oauth_token_criado DEFAULT (SYSUTCDATETIME()),
    expira_em       datetime2(3)  NOT NULL,
    usado_em        datetime2(3)  NULL,                                  -- code resgatado / refresh rodado
    revogado_em     datetime2(3)  NULL,
    redirect_uri    nvarchar(1024) NULL,                                 -- so code
    code_challenge  varchar(64)   NULL                                   -- so code (PKCE S256)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_token_sessao' AND object_id = OBJECT_ID(N'oauth.token'))
    CREATE INDEX ix_oauth_token_sessao ON oauth.token (sessao_id);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_token_expira' AND object_id = OBJECT_ID(N'oauth.token'))
    CREATE INDEX ix_oauth_token_expira ON oauth.token (expira_em);
GO

-- Consentimento lembrado por (utilizador, cliente).
IF OBJECT_ID(N'oauth.consentimento', N'U') IS NULL
CREATE TABLE oauth.consentimento (
    subject_oid  uniqueidentifier NOT NULL,
    client_id    varchar(512) COLLATE Latin1_General_100_BIN2 NOT NULL CONSTRAINT FK_oauth_consent_cliente REFERENCES oauth.cliente(client_id) ON DELETE CASCADE,
    dado_em      datetime2(3) NOT NULL CONSTRAINT DF_oauth_consent_dado DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT PK_oauth_consentimento PRIMARY KEY (subject_oid, client_id)
);
GO

-- Auditoria: sem tokens, codes, state nem emails; so hashes curtos.
IF OBJECT_ID(N'oauth.audit_event', N'U') IS NULL
CREATE TABLE oauth.audit_event (
    id           bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_oauth_audit_event PRIMARY KEY,
    em           datetime2(3) NOT NULL CONSTRAINT DF_oauth_audit_em DEFAULT (SYSUTCDATETIME()),
    tipo         varchar(60)  NOT NULL,
    client_id    varchar(512) COLLATE Latin1_General_100_BIN2 NULL,      -- sem FK: a auditoria sobrevive ao cliente
    subject_oid  uniqueidentifier NULL,
    ip_hash      varchar(32)  NULL,
    detalhe      nvarchar(max) NULL CONSTRAINT CK_oauth_audit_detalhe CHECK (detalhe IS NULL OR ISJSON(detalhe) = 1)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_oauth_audit_event_em' AND object_id = OBJECT_ID(N'oauth.audit_event'))
    CREATE INDEX ix_oauth_audit_event_em ON oauth.audit_event (em);
GO

-- Chaves do ASP.NET DataProtection (cookies/antiforgery), partilhadas entre instancias (o container e read_only: nunca em disco).
IF OBJECT_ID(N'oauth.dp_keys', N'U') IS NULL
CREATE TABLE oauth.dp_keys (
    id    int IDENTITY(1,1) NOT NULL CONSTRAINT PK_oauth_dp_keys PRIMARY KEY,
    nome  nvarchar(200) NOT NULL CONSTRAINT UQ_oauth_dp_keys_nome UNIQUE,
    xml   nvarchar(max) NOT NULL
);
GO

-- 3) Procedures ---------------------------------------------------------------------------------------------
-- Login: o email do Entra corresponde a um acl.principal ativo e nao revogado? (o role oauth nao le o schema acl: so esta procedure)
-- Ownership chaining + EXECUTE AS OWNER: corre com as permissoes do dono do schema; devolve so o estado e o id do principal.
CREATE OR ALTER PROCEDURE oauth.sp_check_access
    @email        nvarchar(320),
    @principal_id int OUTPUT,
    @estado       varchar(20) OUTPUT            -- ok | sem_acesso
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    SET @principal_id = NULL; SET @estado = 'sem_acesso';
    DECLARE @e nvarchar(320) = LOWER(LTRIM(RTRIM(@email)));
    IF @e IS NULL OR @e = N'' RETURN;
    SELECT @principal_id = p.principal_id
      FROM acl.principal p
     WHERE p.email_norm = @e AND p.ativo = 1 AND p.revoked = 0;
    IF @principal_id IS NOT NULL SET @estado = 'ok';
END
GO

-- Limpeza periodica. Uma instancia de cada vez (sp_getapplock transaccional, sem espera): quem nao obtem o lock devolve 0.
CREATE OR ALTER PROCEDURE oauth.sp_prune
    @dcr_unused_hours int = 24,
    @audit_days       int = 180,
    @rows             int = 0 OUTPUT
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    SET @rows = 0;
    IF @dcr_unused_hours < 1 SET @dcr_unused_hours = 1;
    IF @audit_days < 1 SET @audit_days = 1;
    DECLARE @now datetime2(3) = SYSUTCDATETIME(), @n int = 0, @lock int;
    BEGIN TRAN;
        EXEC @lock = sp_getapplock @Resource = N'oauth_prune', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 0;
        IF @lock < 0 BEGIN ROLLBACK; RETURN; END
        DELETE FROM oauth.token WHERE expira_em < DATEADD(DAY, -1, @now);
        SET @rows += @@ROWCOUNT;
        DELETE FROM oauth.sessao WHERE expira_em < DATEADD(DAY, -7, @now) OR (revogada_em IS NOT NULL AND revogada_em < DATEADD(DAY, -30, @now));
        SET @rows += @@ROWCOUNT;
        -- DCR nunca usados
        DELETE c FROM oauth.cliente c
         WHERE c.origem = 'dcr' AND c.criado_em < DATEADD(HOUR, -@dcr_unused_hours, @now) AND c.usado_em IS NULL
           AND NOT EXISTS (SELECT 1 FROM oauth.sessao s WHERE s.client_id = c.client_id);
        SET @rows += @@ROWCOUNT;
        -- DCR parados ha 30 dias e sem sessao ativa
        DELETE c FROM oauth.cliente c
         WHERE c.origem = 'dcr' AND COALESCE(c.usado_em, c.criado_em) < DATEADD(DAY, -30, @now)
           AND NOT EXISTS (SELECT 1 FROM oauth.sessao s WHERE s.client_id = c.client_id AND s.revogada_em IS NULL AND s.expira_em > @now);
        SET @rows += @@ROWCOUNT;
        DELETE FROM oauth.audit_event WHERE em < DATEADD(DAY, -@audit_days, @now);
        SET @rows += @@ROWCOUNT;
    COMMIT;
END
GO

-- Runbook (so o dono; sem GRANT ao role): revogar todas as sessoes de um utilizador (efeito imediato: o access token e verificado na BD em cada pedido).
CREATE OR ALTER PROCEDURE oauth.sp_revogar_sessoes @oid uniqueidentifier, @motivo nvarchar(100) = N'admin'
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE oauth.sessao SET revogada_em = SYSUTCDATETIME(), revogada_motivo = @motivo WHERE subject_oid = @oid AND revogada_em IS NULL;
    SELECT @@ROWCOUNT AS sessoes_revogadas;
END
GO
-- Runbook: bloquear um cliente (authorize/token recusam) e revogar as suas sessoes.
CREATE OR ALTER PROCEDURE oauth.sp_bloquear_cliente @client_id varchar(512), @motivo nvarchar(100) = N'admin'
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE oauth.cliente SET bloqueado = 1 WHERE client_id = @client_id;
    UPDATE oauth.sessao SET revogada_em = SYSUTCDATETIME(), revogada_motivo = @motivo WHERE client_id = @client_id AND revogada_em IS NULL;
    SELECT @@ROWCOUNT AS sessoes_revogadas;
END
GO

-- 4) Role do broker (sem login: criar o login/user a parte, com password gerada fora do repositorio) ---------------
IF DATABASE_PRINCIPAL_ID(N'mcp_oauth') IS NULL CREATE ROLE mcp_oauth;
GO
GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::oauth TO mcp_oauth;
GRANT EXECUTE ON OBJECT::oauth.sp_check_access TO mcp_oauth;
GRANT EXECUTE ON OBJECT::oauth.sp_prune        TO mcp_oauth;
-- runbook: so o dono
DENY EXECUTE ON OBJECT::oauth.sp_revogar_sessoes TO mcp_oauth;
DENY EXECUTE ON OBJECT::oauth.sp_bloquear_cliente TO mcp_oauth;
-- nada fora de [oauth]: dados de negocio (raw/sem), acessos (acl), ETL, auditoria e o schema dbo
IF SCHEMA_ID(N'raw')      IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::raw      TO mcp_oauth;
IF SCHEMA_ID(N'raw_next') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::raw_next TO mcp_oauth;
IF SCHEMA_ID(N'raw_prev') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::raw_prev TO mcp_oauth;
IF SCHEMA_ID(N'sem')      IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::sem      TO mcp_oauth;
IF SCHEMA_ID(N'acl')      IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::acl      TO mcp_oauth;
IF SCHEMA_ID(N'etl')      IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::etl      TO mcp_oauth;
IF SCHEMA_ID(N'audit')    IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::audit    TO mcp_oauth;
DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::dbo TO mcp_oauth;
-- o resto dos roles do MCP nao tem nada a ver com o schema oauth
IF DATABASE_PRINCIPAL_ID(N'mcp_runtime') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::oauth TO mcp_runtime;
IF DATABASE_PRINCIPAL_ID(N'mcp_admin')   IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::oauth TO mcp_admin;
GO
/* Exemplo (executar a mao, fora do repositorio, com password forte; a criacao do LOGIN exige sysadmin):
   USE master; CREATE LOGIN mcp_oauth_login WITH PASSWORD = N'...', CHECK_POLICY = ON, DEFAULT_DATABASE = mcp;
   USE mcp;    CREATE USER mcp_oauth_user FOR LOGIN mcp_oauth_login; ALTER ROLE mcp_oauth ADD MEMBER mcp_oauth_user;
   -> servico: ZOME__Broker__ConnectionString = "Server=...;Database=mcp;User Id=mcp_oauth_login;Password=...;Encrypt=true;TrustServerCertificate=false"
   Runbook (como dono/admin):
      EXEC oauth.sp_revogar_sessoes @oid = '<oid do utilizador no Entra>';     -- revoga todas as sessoes de um utilizador
      EXEC oauth.sp_bloquear_cliente @client_id = 'https://...';               -- bloqueia um cliente e as suas sessoes
   Verificar o isolamento (como o login do broker): SELECT TOP 1 * FROM acl.principal;  -- tem de falhar com "permission denied" */
SELECT o.type_desc, o.name FROM sys.objects o WHERE o.schema_id = SCHEMA_ID(N'oauth') AND o.type IN ('U', 'P') ORDER BY o.type_desc, o.name;
GO
