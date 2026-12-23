/*
  10_mcp_core.sql   (executar como sysadmin; idempotente)
  Cria a BD [mcp] e os objetos permanentes:
    schemas  : raw (dados ativos), raw_next (carga em curso = staging), raw_prev (versao anterior, rollback),
               sem (views para o LLM), acl (quem ve o que), audit (registo de queries), etl (orquestracao)
    tabelas  : etl.config, etl.run_request, etl.event_log, etl.etl_run, etl.run_table,
               etl.table_manifest, etl.column_manifest, etl.column_denylist,
               acl.principal, acl.grant_manual, audit.query_log
  Ordem de execucao: 99_cleanup (se existir lixo do 01) -> 10 -> 11 -> 12 -> 13 (opcional)
  Executar o ficheiro INTEIRO (Ctrl+A, F5).
*/
USE master;
GO
IF DB_ID(N'mcp') IS NULL
    CREATE DATABASE mcp COLLATE Latin1_General_100_CI_AI;
GO
ALTER DATABASE mcp SET RECOVERY SIMPLE;
GO
ALTER DATABASE mcp SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
GO
IF (SELECT is_broker_enabled FROM sys.databases WHERE name = N'mcp') = 0
    ALTER DATABASE mcp SET ENABLE_BROKER WITH ROLLBACK IMMEDIATE;
GO
USE mcp;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- Schemas -------------------------------------------------------------------------------------------
IF SCHEMA_ID(N'raw')      IS NULL EXEC (N'CREATE SCHEMA raw');
IF SCHEMA_ID(N'raw_next') IS NULL EXEC (N'CREATE SCHEMA raw_next');
IF SCHEMA_ID(N'raw_prev') IS NULL EXEC (N'CREATE SCHEMA raw_prev');
IF SCHEMA_ID(N'sem')      IS NULL EXEC (N'CREATE SCHEMA sem');
IF SCHEMA_ID(N'acl')      IS NULL EXEC (N'CREATE SCHEMA acl');
IF SCHEMA_ID(N'audit')    IS NULL EXEC (N'CREATE SCHEMA audit');
IF SCHEMA_ID(N'etl')      IS NULL EXEC (N'CREATE SCHEMA etl');
GO

-- etl: configuracao ---------------------------------------------------------------------------------
IF OBJECT_ID(N'etl.config', N'U') IS NULL
BEGIN
    CREATE TABLE etl.config (
        k nvarchar(64)  NOT NULL CONSTRAINT PK_etl_config PRIMARY KEY,
        v nvarchar(256) NOT NULL
    );
    INSERT etl.config (k, v) VALUES
        (N'source_db',        N'zombi'),   -- nome-alvo da BD de origem (a que e renomeada)
        (N'leads_db',         N'leads'),   -- BD dos pedidos de site
        (N'debounce_seconds', N'10'),      -- segundos de espera apos o ultimo evento relevante, antes de correr o ETL
        (N'min_rows_ratio',   N'0.5');     -- falha se uma tabela ficar com < 50% das linhas da carga anterior
END
GO

-- etl: pedidos de execucao (preenchidos pela notificacao de eventos e pelo reconciliador) ------------
IF OBJECT_ID(N'etl.run_request', N'U') IS NULL
CREATE TABLE etl.run_request (
    request_id   int IDENTITY(1,1) CONSTRAINT PK_etl_run_request PRIMARY KEY,
    requested_at datetime2(3) NOT NULL CONSTRAINT DF_run_request_at DEFAULT (SYSDATETIME()),
    source       varchar(20)  NOT NULL,                       -- event | reconciler | manual
    detail       nvarchar(max) NULL,
    status       varchar(12)  NOT NULL CONSTRAINT DF_run_request_st DEFAULT ('pending')
                 -- pending | running | done | failed | skipped | coalesced
);
GO

-- etl: registo dos eventos DDL recebidos ----------------------------------------------------------
IF OBJECT_ID(N'etl.event_log', N'U') IS NULL
CREATE TABLE etl.event_log (
    id            int IDENTITY(1,1) CONSTRAINT PK_etl_event_log PRIMARY KEY,
    logged_at     datetime2(3) NOT NULL CONSTRAINT DF_event_log_at DEFAULT (SYSDATETIME()),
    event_type    sysname      NOT NULL,
    post_time     datetime2(3) NULL,
    database_name sysname      NULL,
    login_name    sysname      NULL,
    matched       bit          NOT NULL CONSTRAINT DF_event_log_m DEFAULT (0),   -- gerou pedido de ETL?
    tsql_command  nvarchar(max) NULL
);
GO

-- etl: historico de execucoes -------------------------------------------------------------------------
IF OBJECT_ID(N'etl.etl_run', N'U') IS NULL
CREATE TABLE etl.etl_run (
    run_id             int IDENTITY(1,1) CONSTRAINT PK_etl_etl_run PRIMARY KEY,
    request_id         int NULL,
    started_at         datetime2(3) NOT NULL CONSTRAINT DF_etl_run_start DEFAULT (SYSDATETIME()),
    finished_at        datetime2(3) NULL,
    status             varchar(12)  NOT NULL CONSTRAINT DF_etl_run_st DEFAULT ('running'),  -- running|success|failed|skipped
    source_database_id int          NULL,
    source_create_date datetime     NULL,   -- (database_id, create_date) = versao da origem
    atualizacao_data   datetime     NULL,   -- zombi.dbo.atualizacao.data
    tables_loaded      int          NULL,
    rows_loaded        bigint       NULL,
    message            nvarchar(max) NULL
);
IF OBJECT_ID(N'etl.run_table', N'U') IS NULL
CREATE TABLE etl.run_table (
    run_id     int     NOT NULL,
    table_name sysname NOT NULL,
    row_count  bigint  NOT NULL,
    CONSTRAINT PK_etl_run_table PRIMARY KEY (run_id, table_name)
);
GO

-- etl: manifesto de tabelas/colunas (ALLOWLIST; coluna nova na origem = falha do ETL ate ser revista) --
IF OBJECT_ID(N'etl.table_manifest', N'U') IS NULL
CREATE TABLE etl.table_manifest (
    table_name  sysname NOT NULL CONSTRAINT PK_etl_table_manifest PRIMARY KEY,
    is_included bit     NOT NULL,
    reason      nvarchar(200) NULL
);
IF OBJECT_ID(N'etl.column_manifest', N'U') IS NULL
CREATE TABLE etl.column_manifest (
    table_name  sysname NOT NULL,
    column_name sysname NOT NULL,
    ordinal     int     NOT NULL,
    is_included bit     NOT NULL,
    reason      nvarchar(200) NULL,
    CONSTRAINT PK_etl_column_manifest PRIMARY KEY (table_name, column_name)
);
-- colunas/tabelas que NUNCA entram (column_name = '*' exclui a tabela inteira)
IF OBJECT_ID(N'etl.column_denylist', N'U') IS NULL
BEGIN
    CREATE TABLE etl.column_denylist (
        table_name  sysname NOT NULL,
        column_name sysname NOT NULL,
        reason      nvarchar(200) NOT NULL,
        CONSTRAINT PK_etl_column_denylist PRIMARY KEY (table_name, column_name)
    );
    INSERT etl.column_denylist (table_name, column_name, reason) VALUES
        (N'marketCenterLoja', N'casayesOfficeIntegrationSecret', N'segredo'),
        (N'marketCenterLoja', N'smsNome',                        N'credencial'),
        (N'marketCenterLoja', N'smsPassword',                    N'credencial'),
        (N'marketCenterLoja', N'smsApiKey',                      N'credencial'),
        (N'angariacao',       N'fotosComMarcaAgua',              N'volume / sem utilidade para o MCP'),
        (N'angariacao',       N'fotosSemMarcaAgua',              N'volume / sem utilidade para o MCP'),
        (N'utilizador',       N'indicativo',                     N'PII'),
        (N'utilizador',       N'telemovel',                      N'PII'),
        (N'utilizador',       N'idUnicoRede',                    N'identificador externo'),
        (N'utilizador',       N'fotografiaURL',                  N'PII'),
        (N'lead',             N'nome',                           N'PII'),
        (N'lead',             N'apelido',                        N'PII'),
        (N'lead',             N'telemovel',                      N'PII'),
        (N'lead',             N'email',                          N'PII'),
        (N'contacto',         N'nome',                           N'PII'),
        (N'contacto',         N'apelido',                        N'PII'),
        (N'contacto',         N'telemovel',                      N'PII'),
        (N'contacto',         N'email',                          N'PII'),
        (N'qualificacaoComprador', N'*',                         N'dados pessoais do comprador (tabela inteira fora)');
END
GO

-- acl: principais (SSO por email) e grants manuais (geridos pela SPA) ---------------------------------
IF OBJECT_ID(N'acl.principal', N'U') IS NULL
CREATE TABLE acl.principal (
    principal_id int IDENTITY(1,1) CONSTRAINT PK_acl_principal PRIMARY KEY,
    email_norm   nvarchar(320) NOT NULL CONSTRAINT UQ_acl_principal_email UNIQUE,
    idUtilizador int NULL,
    ativo        bit NOT NULL CONSTRAINT DF_acl_principal_ativo DEFAULT (1),     -- vem do ETL
    revoked      bit NOT NULL CONSTRAINT DF_acl_principal_rev DEFAULT (0),       -- kill-switch manual (SPA)
    revoked_at   datetime2(3) NULL,
    note         nvarchar(400) NULL,
    updated_at   datetime2(3) NOT NULL CONSTRAINT DF_acl_principal_upd DEFAULT (SYSDATETIME())
);
IF OBJECT_ID(N'acl.grant_manual', N'U') IS NULL
CREATE TABLE acl.grant_manual (
    grant_id     int IDENTITY(1,1) CONSTRAINT PK_acl_grant_manual PRIMARY KEY,
    principal_id int NOT NULL CONSTRAINT FK_grant_principal REFERENCES acl.principal(principal_id),
    nivel        varchar(10) NOT NULL CONSTRAINT CK_grant_nivel CHECK (nivel IN ('consultor','equipa','hub','bg','master')),
    valor        int NULL,                       -- idUtilizador | idMarketCenterLoja | idMarketCenter ; NULL para master
    valid_from   datetime2(0) NOT NULL CONSTRAINT DF_grant_from DEFAULT (SYSDATETIME()),
    valid_to     datetime2(0) NULL,
    granted_by   nvarchar(320) NOT NULL,
    motivo       nvarchar(400) NULL,
    created_at   datetime2(3) NOT NULL CONSTRAINT DF_grant_created DEFAULT (SYSDATETIME()),
    revoked      bit NOT NULL CONSTRAINT DF_grant_revoked DEFAULT (0),
    CONSTRAINT CK_grant_valor CHECK ((nivel = 'master' AND valor IS NULL) OR (nivel IN ('consultor','equipa','hub','bg') AND valor IS NOT NULL))
);
GO

-- audit: registo de cada query do MCP (o login do MCP so deve ter INSERT/UPDATE aqui, nunca DELETE) ----
IF OBJECT_ID(N'audit.query_log', N'U') IS NULL
CREATE TABLE audit.query_log (
    audit_id     bigint IDENTITY(1,1) CONSTRAINT PK_audit_query_log PRIMARY KEY,
    at           datetime2(3) NOT NULL CONSTRAINT DF_audit_at DEFAULT (SYSDATETIME()),
    principal_id int NULL,
    email_norm   nvarchar(320) NULL,
    tool         varchar(40) NULL,
    sql_hash     varbinary(32) NULL,
    sql_text     nvarchar(max) NULL,
    scope        nvarchar(400) NULL,
    row_count    bigint NULL,
    duration_ms  int NULL,
    result       varchar(20) NULL
);
GO

SELECT s.name AS schema_name, COUNT(t.object_id) AS tabelas
FROM sys.schemas s LEFT JOIN sys.tables t ON t.schema_id = s.schema_id
WHERE s.name IN (N'raw',N'raw_next',N'raw_prev',N'sem',N'acl',N'audit',N'etl')
GROUP BY s.name ORDER BY s.name;
GO
