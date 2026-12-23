/*
  16_mcp_access_admin.sql   (executar DEPOIS do 14; idempotente)
  Gestao de ACESSO (backend da SPA de administracao do servico). As tabelas de acesso ja existem desde o 10:
      acl.principal     : quem pode abrir sessao (1 linha por email SSO; vem do ETL; kill-switch "revoked")
      acl.grant_manual  : o que cada principal pode ver: consultor | equipa | hub | bg | master (com validade e motivo)
  Este script acrescenta:
      audit.acl_change  : registo de TODAS as alteracoes de acesso (quem, quando, o que)
      acl.sp_grant_add / sp_grant_revoke / sp_principal_set_revoked : as unicas escritas permitidas (validam e auditam)
      acl.v_acesso / v_grants / v_opcoes : leitura para a SPA
      role mcp_admin    : EXEC nas 3 procedures + SELECT nas views (nada de raw/sem, nada de sp_open_session)
  A revogacao e IMEDIATA: o servidor MCP abre uma sessao nova por consulta (acl.sp_open_session le estas tabelas).
  O login da SPA (diferente do login de leitura do MCP) e criado a mao ou pelo install.ps1; exemplo no fim.
*/
USE mcp;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- 1) Registo de alteracoes ---------------------------------------------------------------------------------
IF OBJECT_ID(N'audit.acl_change', N'U') IS NULL
CREATE TABLE audit.acl_change (
    change_id    bigint IDENTITY(1,1) CONSTRAINT PK_audit_acl_change PRIMARY KEY,
    at           datetime2(3)  NOT NULL CONSTRAINT DF_audit_acl_change_at DEFAULT (SYSDATETIME()),
    changed_by   nvarchar(320) NOT NULL,
    action       varchar(30)   NOT NULL,      -- grant_add | grant_revoke | principal_revoke | principal_restore
    principal_id int           NULL,
    grant_id     int           NULL,
    nivel        varchar(10)   NULL,
    valor        int           NULL,
    detail       nvarchar(400) NULL
);
GO

-- 2) Procedures de escrita (validam, gravam e auditam numa transacao) ----------------------------------------
CREATE OR ALTER PROCEDURE acl.sp_grant_add
    @principal_id int, @nivel varchar(10), @valor int = NULL, @valid_to datetime2(0) = NULL,
    @motivo nvarchar(400) = NULL, @by nvarchar(320), @grant_id int = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF NULLIF(LTRIM(RTRIM(@by)), N'') IS NULL THROW 50106, N'Falta quem faz a alteracao (@by).', 1;
    IF NOT EXISTS (SELECT 1 FROM acl.principal WHERE principal_id = @principal_id) THROW 50101, N'Utilizador (principal) inexistente.', 1;
    IF @nivel NOT IN ('consultor', 'equipa', 'hub', 'bg', 'master') THROW 50102, N'Nivel invalido (consultor | equipa | hub | bg | master).', 1;
    IF @nivel = 'master' AND @valor IS NOT NULL THROW 50103, N'O nivel master nao leva valor.', 1;
    IF @nivel IN ('consultor', 'equipa', 'hub', 'bg') AND @valor IS NULL THROW 50104, N'Os niveis consultor, equipa, hub e bg exigem valor (id).', 1;
    IF @valid_to IS NOT NULL AND @valid_to <= SYSDATETIME() THROW 50105, N'A data de fim ja passou.', 1;
    IF @nivel = 'consultor' AND NOT EXISTS (SELECT 1 FROM raw.utilizador WHERE idUtilizador = @valor) THROW 50107, N'Consultor inexistente.', 1;
    IF @nivel = 'equipa' AND NOT EXISTS (SELECT 1 FROM raw.equipa WHERE idEquipa = @valor) THROW 50112, N'Equipa inexistente.', 1;
    IF @nivel = 'hub'    AND NOT EXISTS (SELECT 1 FROM raw.marketCenterLoja WHERE idMarketCenterLoja = @valor) THROW 50108, N'Hub inexistente.', 1;
    IF @nivel = 'bg'     AND NOT EXISTS (SELECT 1 FROM raw.marketCenter WHERE idMarketCenter = @valor) THROW 50109, N'Business group inexistente.', 1;
    IF EXISTS (SELECT 1 FROM acl.grant_manual g
               WHERE g.principal_id = @principal_id AND g.nivel = @nivel AND ISNULL(g.valor, -1) = ISNULL(@valor, -1)
                 AND g.revoked = 0 AND (g.valid_to IS NULL OR g.valid_to > SYSDATETIME()))
        THROW 50110, N'Ja existe um grant ativo igual para este utilizador.', 1;

    BEGIN TRAN;
        -- valid_from e datetime2(0): -1 s evita que o arredondamento (para cima) o ponha no futuro e o grant so valha ao fim de 1 s
        INSERT acl.grant_manual (principal_id, nivel, valor, valid_from, valid_to, granted_by, motivo)
        VALUES (@principal_id, @nivel, @valor, DATEADD(SECOND, -1, SYSDATETIME()), @valid_to, LTRIM(RTRIM(@by)), NULLIF(LTRIM(RTRIM(@motivo)), N''));
        SET @grant_id = SCOPE_IDENTITY();
        INSERT audit.acl_change (changed_by, action, principal_id, grant_id, nivel, valor, detail)
        VALUES (LTRIM(RTRIM(@by)), 'grant_add', @principal_id, @grant_id, @nivel, @valor,
                LEFT(CONCAT(N'valid_to=', ISNULL(CONVERT(nvarchar(19), @valid_to, 120), N'-'), N'; motivo=', ISNULL(@motivo, N'-')), 400));
    COMMIT;
END
GO

CREATE OR ALTER PROCEDURE acl.sp_grant_revoke @grant_id int, @by nvarchar(320)
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF NULLIF(LTRIM(RTRIM(@by)), N'') IS NULL THROW 50106, N'Falta quem faz a alteracao (@by).', 1;
    DECLARE @pid int, @nivel varchar(10), @valor int;
    SELECT @pid = principal_id, @nivel = nivel, @valor = valor FROM acl.grant_manual WHERE grant_id = @grant_id AND revoked = 0;
    IF @pid IS NULL THROW 50111, N'Grant inexistente ou ja revogado.', 1;
    BEGIN TRAN;
        UPDATE acl.grant_manual SET revoked = 1 WHERE grant_id = @grant_id;
        INSERT audit.acl_change (changed_by, action, principal_id, grant_id, nivel, valor)
        VALUES (LTRIM(RTRIM(@by)), 'grant_revoke', @pid, @grant_id, @nivel, @valor);
    COMMIT;
END
GO

-- kill-switch: o utilizador deixa de conseguir abrir sessao (mesmo com grants), ate ser restaurado
CREATE OR ALTER PROCEDURE acl.sp_principal_set_revoked @principal_id int, @revoked bit, @by nvarchar(320), @note nvarchar(400) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF NULLIF(LTRIM(RTRIM(@by)), N'') IS NULL THROW 50106, N'Falta quem faz a alteracao (@by).', 1;
    IF NOT EXISTS (SELECT 1 FROM acl.principal WHERE principal_id = @principal_id) THROW 50101, N'Utilizador (principal) inexistente.', 1;
    BEGIN TRAN;
        UPDATE acl.principal
           SET revoked = @revoked, revoked_at = CASE WHEN @revoked = 1 THEN SYSDATETIME() END,
               note = COALESCE(NULLIF(LTRIM(RTRIM(@note)), N''), note), updated_at = SYSDATETIME()
         WHERE principal_id = @principal_id;
        INSERT audit.acl_change (changed_by, action, principal_id, detail)
        VALUES (LTRIM(RTRIM(@by)), CASE WHEN @revoked = 1 THEN 'principal_revoke' ELSE 'principal_restore' END, @principal_id, LEFT(@note, 400));
    COMMIT;
END
GO

-- 3) Views de leitura (para a SPA) --------------------------------------------------------------------------
CREATE OR ALTER VIEW acl.v_grants AS
SELECT g.grant_id, g.principal_id, p.email_norm AS email, g.nivel, g.valor,
       CASE g.nivel WHEN 'consultor' THEN (SELECT u.nome FROM raw.utilizador u WHERE u.idUtilizador = g.valor)
                    WHEN 'equipa' THEN (SELECT COALESCE(NULLIF(e.nomeEquipa, N''), e.nome) FROM raw.equipa e WHERE e.idEquipa = g.valor)
                    WHEN 'hub'    THEN (SELECT l.designacao FROM raw.marketCenterLoja l WHERE l.idMarketCenterLoja = g.valor)
                    WHEN 'bg'     THEN (SELECT m.designacao FROM raw.marketCenter m WHERE m.idMarketCenter = g.valor)
                    ELSE NULL END AS valor_desc,
       g.valid_from, g.valid_to, g.granted_by, g.motivo, g.created_at, g.revoked,
       CASE WHEN g.revoked = 1 THEN 'revogado'
            WHEN g.valid_to IS NOT NULL AND g.valid_to <= SYSDATETIME() THEN 'expirado'
            WHEN g.valid_from > SYSDATETIME() THEN 'futuro'
            ELSE 'ativo' END AS estado
FROM acl.grant_manual g
JOIN acl.principal p ON p.principal_id = g.principal_id;
GO
CREATE OR ALTER VIEW acl.v_acesso AS
SELECT p.principal_id, p.email_norm AS email, p.idUtilizador AS id_utilizador, u.nome, p.ativo, p.revoked, p.revoked_at, p.note,
       (SELECT COUNT(*) FROM acl.v_grants g WHERE g.principal_id = p.principal_id AND g.estado = 'ativo') AS grants_ativos,
       CAST(CASE WHEN EXISTS (SELECT 1 FROM acl.v_grants g WHERE g.principal_id = p.principal_id AND g.estado = 'ativo' AND g.nivel = 'master') THEN 1 ELSE 0 END AS bit) AS tem_master,
       tu.designacao AS tipo, cg.cargos, hb.hubs, p.updated_at
FROM acl.principal p
LEFT JOIN raw.utilizador u ON u.idUtilizador = p.idUtilizador
LEFT JOIN raw.tipoUtilizador tu ON tu.idTipoUtilizador = u.idTipoUtilizador
OUTER APPLY (SELECT STRING_AGG(CAST(c.nome AS nvarchar(max)), N', ') WITHIN GROUP (ORDER BY c.nome) AS cargos
             FROM raw.rel_utilizador_cargoEquipa r JOIN raw.cargoEquipa c ON c.idcargoEquipa = r.idcargoEquipa
             WHERE r.idUtilizador = p.idUtilizador) cg
OUTER APPLY (SELECT STRING_AGG(CAST(l.designacao AS nvarchar(max)), N', ') WITHIN GROUP (ORDER BY l.designacao) AS hubs
             FROM raw.rel_utilizador_marketCenterLoja r JOIN raw.marketCenterLoja l ON l.idMarketCenterLoja = r.idMarketCenterLoja
             WHERE r.idUtilizador = p.idUtilizador) hb;
GO
-- hub(s) de cada utilizador (filtro por hub da SPA; a SPA nao le raw diretamente)
CREATE OR ALTER VIEW acl.v_acesso_hub AS
SELECT p.principal_id, r.idMarketCenterLoja AS id_hub
FROM acl.principal p
JOIN raw.rel_utilizador_marketCenterLoja r ON r.idUtilizador = p.idUtilizador;
GO
-- opcoes para os selects da SPA (hubs e business groups; pessoas procuram-se por nome em v_acesso)
CREATE OR ALTER VIEW acl.v_opcoes AS
SELECT CAST('hub' AS varchar(10)) AS tipo, l.idMarketCenterLoja AS id, l.designacao AS nome FROM raw.marketCenterLoja l
UNION ALL
SELECT 'bg', m.idMarketCenter, m.designacao FROM raw.marketCenter m
UNION ALL
SELECT 'equipa', e.idEquipa, COALESCE(NULLIF(e.nomeEquipa, N''), e.nome) FROM raw.equipa e WHERE e.ativo = 1;
GO

-- 4) Role de administracao (login da SPA; NAO e o login de leitura do MCP) -----------------------------------
IF DATABASE_PRINCIPAL_ID(N'mcp_admin') IS NULL CREATE ROLE mcp_admin;
GO
GRANT EXECUTE ON OBJECT::acl.sp_grant_add             TO mcp_admin;
GRANT EXECUTE ON OBJECT::acl.sp_grant_revoke          TO mcp_admin;
GRANT EXECUTE ON OBJECT::acl.sp_principal_set_revoked TO mcp_admin;
GRANT SELECT  ON OBJECT::acl.v_acesso     TO mcp_admin;
GRANT SELECT  ON OBJECT::acl.v_acesso_hub TO mcp_admin;
GRANT SELECT  ON OBJECT::acl.v_grants     TO mcp_admin;
GRANT SELECT  ON OBJECT::acl.v_opcoes     TO mcp_admin;
GRANT SELECT  ON OBJECT::audit.acl_change TO mcp_admin;
GRANT SELECT  ON OBJECT::audit.query_log  TO mcp_admin;
IF OBJECT_ID(N'etl.v_etl_log', N'V') IS NOT NULL GRANT SELECT ON OBJECT::etl.v_etl_log TO mcp_admin;
-- o admin nao le dados de negocio nem abre sessoes de consulta
DENY SELECT, INSERT, UPDATE, DELETE ON SCHEMA::raw TO mcp_admin;
DENY SELECT ON SCHEMA::sem TO mcp_admin;
DENY EXECUTE ON OBJECT::acl.sp_open_session TO mcp_admin;
DENY EXECUTE ON OBJECT::acl.sp_set_secret   TO mcp_admin;
GO
/* Login da SPA (a mao, password forte, fora do repositorio):
   USE master; CREATE LOGIN mcp_admin_login WITH PASSWORD = N'...', CHECK_POLICY = ON, DEFAULT_DATABASE = mcp;
   USE mcp;    CREATE USER mcp_admin_user FOR LOGIN mcp_admin_login; ALTER ROLE mcp_admin ADD MEMBER mcp_admin_user;
   -> servico: ZOME__Admin__ConnectionString = "...;Database=mcp;User Id=mcp_admin_login;Password=..." */

SELECT o.type_desc, o.name FROM sys.objects o
WHERE o.schema_id IN (SCHEMA_ID(N'acl'), SCHEMA_ID(N'audit')) AND o.type IN ('P', 'V', 'U') AND (o.name LIKE N'sp[_]%' OR o.name LIKE N'v[_]%' OR o.name = N'acl_change')
ORDER BY o.name;
GO
