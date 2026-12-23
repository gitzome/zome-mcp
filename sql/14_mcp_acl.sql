/*
  14_mcp_acl.sql   (executar DEPOIS do 12; idempotente)
  Identidade e ambito dentro da BD:
    acl.app_secret / acl.sp_set_secret   : segredo partilhado entre o servidor MCP e a BD (guardado so como hash+salt)
    acl.sp_open_session                  : o servidor chama-a UMA vez por ligacao. Valida o segredo, resolve o principal
                                           (email) e fixa pid/uid/rede em SESSION_CONTEXT com @read_only = 1
    acl.fn_scope_person / fn_scope_hub   : funcoes inline de ambito, usadas pelas views [sem] (ou por RLS nativa)
    audit.sp_log_start / sp_log_end      : auditoria (antes e depois de cada query)
    role mcp_runtime                     : SELECT so em [sem] + EXEC dos procedimentos acima; DENY no resto

  NOTA: o SQL Server nao tem HMAC nativo. Em vez do token HMAC+TTL discutido, a procedure exige o segredo partilhado.
  O LLM nao o conhece (so existe na configuracao do servidor), a guarda por AST bloqueia EXEC, e SESSION_CONTEXT
  em modo read_only nao pode ser alterado nem apagado ate a ligacao fechar. O servidor usa Pooling=False.
  Ambito: o dono de uma linha e uma PESSOA (idUtilizador). Quem ve:
    master -> tudo | consultor -> a propria linha | equipa -> pessoas dessa equipa (Agente Lider) | hub -> pessoas desse hub | bg -> pessoas desse business group
*/
USE mcp;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- 1) Segredo partilhado ------------------------------------------------------------------------------
IF OBJECT_ID(N'acl.app_secret', N'U') IS NULL
CREATE TABLE acl.app_secret (
    id         tinyint NOT NULL CONSTRAINT PK_acl_app_secret PRIMARY KEY CONSTRAINT CK_acl_app_secret CHECK (id = 1),
    salt       varbinary(16) NOT NULL,
    hash       varbinary(32) NOT NULL,
    updated_at datetime2(3) NOT NULL CONSTRAINT DF_acl_app_secret_at DEFAULT (SYSDATETIME())
);
GO
-- So para administracao (nao dar EXEC ao mcp_runtime). Uso:  EXEC acl.sp_set_secret N'<48+ caracteres aleatorios>';
CREATE OR ALTER PROCEDURE acl.sp_set_secret @secret nvarchar(200)
AS
BEGIN
    SET NOCOUNT ON;
    IF LEN(@secret) < 32 THROW 50101, N'O segredo tem de ter pelo menos 32 caracteres.', 1;
    DECLARE @salt varbinary(16) = CRYPT_GEN_RANDOM(16);
    DECLARE @hash varbinary(32) = HASHBYTES('SHA2_256', @salt + CONVERT(varbinary(400), @secret));
    MERGE acl.app_secret AS t USING (SELECT 1 AS id) AS s ON t.id = s.id
    WHEN MATCHED THEN UPDATE SET salt = @salt, hash = @hash, updated_at = SYSDATETIME()
    WHEN NOT MATCHED THEN INSERT (id, salt, hash) VALUES (1, @salt, @hash);
END
GO

-- 2) Abertura de sessao ---------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE acl.sp_open_session
    @email  nvarchar(320),
    @secret nvarchar(200),
    @estado varchar(20) OUTPUT,        -- ok | sem_acesso | segredo_invalido | sessao_reutilizada
    @principal_id int = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @estado = 'sem_acesso'; SET @principal_id = NULL;

    -- ligacao ja tem identidade (pool nao resetado): recusar, nunca sobrepor
    IF SESSION_CONTEXT(N'pid') IS NOT NULL BEGIN SET @estado = 'sessao_reutilizada'; RETURN; END

    IF NOT EXISTS (SELECT 1 FROM acl.app_secret s
                   WHERE s.hash = HASHBYTES('SHA2_256', s.salt + CONVERT(varbinary(400), @secret)))
    BEGIN SET @estado = 'segredo_invalido'; RETURN; END

    DECLARE @pid int, @uid int, @rede bit = 0, @e nvarchar(320) = LOWER(LTRIM(RTRIM(@email)));

    SELECT @pid = p.principal_id, @uid = p.idUtilizador
      FROM acl.principal p
     WHERE p.email_norm = @e AND p.ativo = 1 AND p.revoked = 0;
    IF @pid IS NULL RETURN;

    IF EXISTS (SELECT 1 FROM acl.grant_manual g
               WHERE g.principal_id = @pid AND g.revoked = 0 AND g.nivel = 'master'
                 AND g.valid_from <= SYSDATETIME() AND (g.valid_to IS NULL OR g.valid_to > SYSDATETIME()))
        SET @rede = 1;

    EXEC sp_set_session_context @key = N'pid',  @value = @pid,  @read_only = 1;
    EXEC sp_set_session_context @key = N'uid',  @value = @uid,  @read_only = 1;   -- pode ser NULL
    EXEC sp_set_session_context @key = N'rede', @value = @rede, @read_only = 1;
    SET @principal_id = @pid; SET @estado = 'ok';
END
GO

-- 3) Funcoes de ambito (inline; sem SCHEMABINDING para nao bloquear o swap) ---------------------------------
-- dono da linha = pessoa
CREATE OR ALTER FUNCTION acl.fn_scope_person (@owner int)
RETURNS TABLE
AS
RETURN
    SELECT CAST(1 AS bit) AS ok
    WHERE SESSION_CONTEXT(N'pid') IS NOT NULL
      AND ( CONVERT(bit, SESSION_CONTEXT(N'rede')) = 1
         OR ( @owner IS NOT NULL AND
              ( @owner = CONVERT(int, SESSION_CONTEXT(N'uid'))
                OR EXISTS (SELECT 1 FROM acl.grant_manual g
                           WHERE g.principal_id = CONVERT(int, SESSION_CONTEXT(N'pid')) AND g.revoked = 0
                             AND g.valid_from <= SYSDATETIME() AND (g.valid_to IS NULL OR g.valid_to > SYSDATETIME())
                             AND ( (g.nivel = 'consultor' AND g.valor = @owner)
                                OR (g.nivel = 'equipa' AND g.valor IN (SELECT q.idEquipa FROM raw.rel_utilizador_equipa q WHERE q.idUtilizador = @owner))
                                OR (g.nivel = 'hub' AND g.valor IN (SELECT r.idMarketCenterLoja FROM raw.rel_utilizador_marketCenterLoja r WHERE r.idUtilizador = @owner))
                                OR (g.nivel = 'bg'  AND g.valor IN (SELECT u.idMarketCenter FROM raw.utilizador u WHERE u.idUtilizador = @owner)) ))
              ) ) );
GO
-- dono da linha = hub
CREATE OR ALTER FUNCTION acl.fn_scope_hub (@hub int)
RETURNS TABLE
AS
RETURN
    SELECT CAST(1 AS bit) AS ok
    WHERE SESSION_CONTEXT(N'pid') IS NOT NULL
      AND ( CONVERT(bit, SESSION_CONTEXT(N'rede')) = 1
         OR ( @hub IS NOT NULL AND
              ( EXISTS (SELECT 1 FROM raw.rel_utilizador_marketCenterLoja r
                        WHERE r.idUtilizador = CONVERT(int, SESSION_CONTEXT(N'uid')) AND r.idMarketCenterLoja = @hub)
                OR EXISTS (SELECT 1 FROM acl.grant_manual g
                           WHERE g.principal_id = CONVERT(int, SESSION_CONTEXT(N'pid')) AND g.revoked = 0
                             AND g.valid_from <= SYSDATETIME() AND (g.valid_to IS NULL OR g.valid_to > SYSDATETIME())
                             AND ( (g.nivel = 'hub' AND g.valor = @hub)
                                OR (g.nivel = 'bg'  AND g.valor IN (SELECT l.idMarketCenter FROM raw.marketCenterLoja l WHERE l.idMarketCenterLoja = @hub)) ))
              ) ) );
GO

-- 4) Auditoria -------------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE audit.sp_log_start
    @principal_id int = NULL, @email nvarchar(320) = NULL, @tool varchar(40), @sql nvarchar(max), @scope nvarchar(400) = NULL,
    @audit_id bigint OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    INSERT audit.query_log (principal_id, email_norm, tool, sql_hash, sql_text, scope)
    VALUES (@principal_id, LOWER(@email), @tool, HASHBYTES('SHA2_256', @sql), @sql, @scope);
    SET @audit_id = SCOPE_IDENTITY();
END
GO
CREATE OR ALTER PROCEDURE audit.sp_log_end @audit_id bigint, @row_count bigint = NULL, @duration_ms int = NULL, @result varchar(20)
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE audit.query_log SET row_count = @row_count, duration_ms = @duration_ms, result = @result WHERE audit_id = @audit_id;
END
GO

-- 5) Role do servidor MCP (sem login: criar o login/user a parte, com password gerada fora do repositorio) ----
IF DATABASE_PRINCIPAL_ID(N'mcp_runtime') IS NULL CREATE ROLE mcp_runtime;
GO
GRANT SELECT ON SCHEMA::sem TO mcp_runtime;
GRANT EXECUTE ON OBJECT::acl.sp_open_session TO mcp_runtime;
GRANT EXECUTE ON OBJECT::audit.sp_log_start  TO mcp_runtime;
GRANT EXECUTE ON OBJECT::audit.sp_log_end    TO mcp_runtime;
DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::raw      TO mcp_runtime;
DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::raw_next TO mcp_runtime;
DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER ON SCHEMA::raw_prev TO mcp_runtime;
DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::acl   TO mcp_runtime;
DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::etl   TO mcp_runtime;
DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::audit TO mcp_runtime;
GO
/* Exemplo (executar a mao, fora do repositorio, com password forte):
   USE master; CREATE LOGIN mcp_runtime_login WITH PASSWORD = N'...', CHECK_POLICY = ON, DEFAULT_DATABASE = mcp;
   USE mcp;    CREATE USER mcp_runtime_user FOR LOGIN mcp_runtime_login; ALTER ROLE mcp_runtime ADD MEMBER mcp_runtime_user;
   EXEC acl.sp_set_secret N'<o mesmo valor de Zome__SessionSecret>';
   Primeiro MASTER:  INSERT acl.grant_manual (principal_id, nivel, granted_by, motivo)
                     SELECT principal_id, 'master', N'bootstrap', N'primeiro master' FROM acl.principal WHERE email_norm = N'nome@zome.pt';
*/
SELECT name FROM sys.objects WHERE schema_id IN (SCHEMA_ID(N'acl'), SCHEMA_ID(N'audit')) AND type IN ('P','IF','U') ORDER BY name;
GO
