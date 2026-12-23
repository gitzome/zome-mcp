/*
  12_mcp_etl.sql   (executar DEPOIS do 10 e 11; idempotente)
  Procedures do ETL, todas em [mcp].[etl]:
    usp_seed_manifest  : regista tabelas/colunas da origem no manifesto (allowlist). 1a vez: tudo menos a denylist.
                         Depois: o que for NOVO entra com is_included = 0 ("rever") - fail-closed.
    usp_run            : carrega a origem para raw_next, valida, atualiza acl.principal, faz o swap.
    usp_swap           : troca raw_next -> raw numa transacao (raw antigo fica em raw_prev, rollback imediato).
    usp_reconcile      : rede de seguranca; se a origem tem versao nova e nao ha pedido, cria um.
    usp_tick           : chamar de 30 em 30 s (job do SQL Agent ou worker): reconcilia + debounce + usp_run.

  NOTA: ALTER SCHEMA ... TRANSFER move UM objeto de cada vez (nao o schema inteiro), por isso o swap
  percorre as tabelas. As views [sem] resolvem por nome (sem SCHEMABINDING) e continuam validas.
  PONTO EM ABERTO (testar na instancia): DROP/CREATE SECURITY POLICY dentro do swap - ver marca "HOOK RLS".
*/
USE mcp;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- 0) Nomes de colunas em ASCII no raw (a origem tem colunas como designa+cedilha+til+o). Feito com NCHAR para o
--    script nao depender da codificacao do ficheiro. A origem continua a ser referida pelo nome original no manifesto.
CREATE OR ALTER FUNCTION etl.fn_ascii (@s sysname)
RETURNS sysname
AS
BEGIN
    DECLARE @r nvarchar(128) = @s COLLATE Latin1_General_BIN2;
    SET @r = REPLACE(@r, NCHAR(231), N'c');  SET @r = REPLACE(@r, NCHAR(199), N'C');   -- c cedilha
    SET @r = REPLACE(@r, NCHAR(227), N'a');  SET @r = REPLACE(@r, NCHAR(195), N'A');   -- a til
    SET @r = REPLACE(@r, NCHAR(245), N'o');  SET @r = REPLACE(@r, NCHAR(213), N'O');   -- o til
    SET @r = REPLACE(@r, NCHAR(225), N'a');  SET @r = REPLACE(@r, NCHAR(224), N'a');  SET @r = REPLACE(@r, NCHAR(226), N'a');
    SET @r = REPLACE(@r, NCHAR(233), N'e');  SET @r = REPLACE(@r, NCHAR(234), N'e');
    SET @r = REPLACE(@r, NCHAR(237), N'i');
    SET @r = REPLACE(@r, NCHAR(243), N'o');  SET @r = REPLACE(@r, NCHAR(244), N'o');
    SET @r = REPLACE(@r, NCHAR(250), N'u');
    RETURN @r;
END
GO

-- 1) Manifesto -----------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE etl.usp_seed_manifest
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @src sysname = (SELECT v FROM etl.config WHERE k = N'source_db'), @sql nvarchar(max),
            @first bit = CASE WHEN EXISTS (SELECT 1 FROM etl.table_manifest) THEN 0 ELSE 1 END;
    IF DB_ID(@src) IS NULL THROW 50001, N'BD de origem nao existe.', 1;

    SET @sql = N'
    INSERT etl.table_manifest (table_name, is_included, reason)
    SELECT t.name COLLATE DATABASE_DEFAULT,
           CASE WHEN dn.reason IS NOT NULL THEN 0 WHEN @first = 1 THEN 1 ELSE 0 END,
           COALESCE(dn.reason, CASE WHEN @first = 0 THEN N''novo - rever'' END)
    FROM ' + QUOTENAME(@src) + N'.sys.tables t
    OUTER APPLY (SELECT TOP 1 d.reason FROM etl.column_denylist d
                 WHERE d.table_name = t.name COLLATE DATABASE_DEFAULT AND d.column_name = N''*'') dn
    WHERE t.is_ms_shipped = 0
      AND NOT EXISTS (SELECT 1 FROM etl.table_manifest m WHERE m.table_name = t.name COLLATE DATABASE_DEFAULT);

    INSERT etl.column_manifest (table_name, column_name, ordinal, is_included, reason)
    SELECT t.name COLLATE DATABASE_DEFAULT, c.name COLLATE DATABASE_DEFAULT, c.column_id,
           CASE WHEN dn.reason IS NOT NULL THEN 0 WHEN @first = 1 THEN 1 ELSE 0 END,
           COALESCE(dn.reason, CASE WHEN @first = 0 THEN N''novo - rever'' END)
    FROM ' + QUOTENAME(@src) + N'.sys.tables t
    JOIN ' + QUOTENAME(@src) + N'.sys.columns c ON c.object_id = t.object_id
    OUTER APPLY (SELECT TOP 1 d.reason FROM etl.column_denylist d
                 WHERE d.table_name = t.name COLLATE DATABASE_DEFAULT
                   AND d.column_name IN (c.name COLLATE DATABASE_DEFAULT, N''*'')) dn
    WHERE t.is_ms_shipped = 0
      AND NOT EXISTS (SELECT 1 FROM etl.column_manifest m
                      WHERE m.table_name = t.name COLLATE DATABASE_DEFAULT AND m.column_name = c.name COLLATE DATABASE_DEFAULT);';
    EXEC sp_executesql @sql, N'@first bit', @first = @first;

    -- o que ficou por rever
    SELECT table_name, NULL AS column_name, reason FROM etl.table_manifest  WHERE is_included = 0 AND reason = N'novo - rever'
    UNION ALL
    SELECT table_name, column_name, reason          FROM etl.column_manifest WHERE is_included = 0 AND reason = N'novo - rever';
END
GO

-- 2) Swap ----------------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE etl.usp_swap
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    SET LOCK_TIMEOUT 10000;   -- o swap espera ate 10 s por queries em curso (Sch-M); depois falha e faz rollback
    DECLARE @sql nvarchar(max) = N'';

    -- 1. apagar a versao anterior (raw_prev)   2. raw -> raw_prev   3. raw_next -> raw
    SELECT @sql += N'DROP TABLE raw_prev.' + QUOTENAME(name) + N';'
        FROM sys.tables WHERE schema_id = SCHEMA_ID(N'raw_prev');
    SELECT @sql += N'ALTER SCHEMA raw_prev TRANSFER raw.' + QUOTENAME(name) + N';'
        FROM sys.tables WHERE schema_id = SCHEMA_ID(N'raw');
    SELECT @sql += N'ALTER SCHEMA raw TRANSFER raw_next.' + QUOTENAME(name) + N';'
        FROM sys.tables WHERE schema_id = SCHEMA_ID(N'raw_next');

    BEGIN TRAN;
        -- HOOK RLS: aqui entra, se a RLS nativa for escolhida: DROP SECURITY POLICY ... (antes do TRANSFER)
        EXEC sp_executesql @sql;
        -- HOOK RLS: ... e CREATE SECURITY POLICY gerada do manifesto (depois do TRANSFER)
    COMMIT;
END
GO

-- 3) ETL completo --------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE etl.usp_run
    @request_id int = NULL,
    @force bit = 0          -- 1 = carregar mesmo que esta versao da origem ja tenha sido carregada (pedidos de evento/manuais)
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;   -- origem quiescente apos o rename; nao prender locks

    DECLARE @src sysname = (SELECT v FROM etl.config WHERE k = N'source_db'),
            @leads sysname = (SELECT v FROM etl.config WHERE k = N'leads_db'),
            @ratio decimal(4,2) = (SELECT CAST(v AS decimal(4,2)) FROM etl.config WHERE k = N'min_rows_ratio'),
            @run_id int, @dbid int, @dbid2 int, @cdate datetime, @cdate2 datetime, @state tinyint, @lr int,
            @sql nvarchar(max), @msg nvarchar(max), @warn nvarchar(max) = N'', @ldate datetime,
            @t sysname, @cols nvarchar(max), @r bigint, @tables int = 0, @rows bigint = 0, @prev int;

    -- um run de cada vez
    EXEC @lr = sp_getapplock @Resource = N'mcp_etl_run', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = 0;
    IF @lr < 0
    BEGIN
        IF @request_id IS NOT NULL UPDATE etl.run_request SET status = 'pending' WHERE request_id = @request_id;
        RETURN;
    END

    INSERT etl.etl_run (request_id) VALUES (@request_id);
    SET @run_id = SCOPE_IDENTITY();
    IF @request_id IS NOT NULL UPDATE etl.run_request SET status = 'running' WHERE request_id = @request_id;

    SELECT @dbid = database_id, @cdate = create_date, @state = state FROM sys.databases WHERE name = @src;

    IF @dbid IS NULL OR @state <> 0 OR EXISTS (SELECT 1 FROM sys.databases WHERE name = @src AND user_access <> 0)
    BEGIN
        UPDATE etl.etl_run SET status = 'failed', finished_at = SYSDATETIME(), message = N'BD de origem inexistente, offline ou em SINGLE_USER (troca em curso).' WHERE run_id = @run_id;
        IF @request_id IS NOT NULL UPDATE etl.run_request SET status = 'failed' WHERE request_id = @request_id;
        EXEC sp_releaseapplock @Resource = N'mcp_etl_run', @LockOwner = N'Session';
        RETURN;
    END

    UPDATE etl.etl_run SET source_database_id = @dbid, source_create_date = @cdate WHERE run_id = @run_id;

    -- idempotencia: esta versao da origem ja foi carregada (so o reconciliador/timer respeita isto; evento e manual forcam)
    IF @force = 0 AND EXISTS (SELECT 1 FROM etl.etl_run WHERE status = 'success' AND source_database_id = @dbid AND source_create_date = @cdate)
    BEGIN
        UPDATE etl.etl_run SET status = 'skipped', finished_at = SYSDATETIME(), message = N'Versao ja carregada.' WHERE run_id = @run_id;
        IF @request_id IS NOT NULL UPDATE etl.run_request SET status = 'skipped' WHERE request_id = @request_id;
        EXEC sp_releaseapplock @Resource = N'mcp_etl_run', @LockOwner = N'Session';
        RETURN;
    END

    BEGIN TRY
        -- 0) manifesto automatico: 1.a vez regista tudo menos a denylist; depois, o que for NOVO na origem entra como
        --    is_included = 0 ('novo - rever'): NAO e carregado (fail-closed para dados) mas NAO bloqueia o ETL; fica em aviso.
        CREATE TABLE #rev (table_name sysname COLLATE DATABASE_DEFAULT, column_name sysname COLLATE DATABASE_DEFAULT NULL, reason nvarchar(200) NULL);
        INSERT #rev EXEC etl.usp_seed_manifest;
        IF EXISTS (SELECT 1 FROM #rev)
        BEGIN
            SELECT @msg = STRING_AGG(x.n, N', ') FROM
                (SELECT TOP 10 table_name + ISNULL(N'.' + column_name, N'') AS n FROM #rev ORDER BY 1) x;
            SET @warn += N'Novo na origem, NAO carregado (rever em etl.column_manifest/table_manifest): '
                       + CAST((SELECT COUNT(*) FROM #rev) AS nvarchar(10)) + N' item(ns), ex.: ' + @msg + N'. ';
        END

        -- a) deriva de schema: tudo o que existe na origem tem de estar no manifesto (e vice-versa) -----
        CREATE TABLE #src_cols (table_name sysname COLLATE DATABASE_DEFAULT, column_name sysname COLLATE DATABASE_DEFAULT);
        SET @sql = N'INSERT #src_cols SELECT t.name, c.name FROM ' + QUOTENAME(@src) + N'.sys.tables t JOIN '
                 + QUOTENAME(@src) + N'.sys.columns c ON c.object_id = t.object_id WHERE t.is_ms_shipped = 0';
        EXEC (@sql);

        SELECT @msg = STRING_AGG(x.n, N', ') FROM
            (SELECT TOP 20 s.table_name + N'.' + s.column_name AS n FROM #src_cols s
             WHERE NOT EXISTS (SELECT 1 FROM etl.column_manifest m WHERE m.table_name = s.table_name AND m.column_name = s.column_name)) x;
        IF @msg IS NOT NULL
        BEGIN
            SET @msg = N'Colunas novas na origem fora do manifesto (correr etl.usp_seed_manifest e rever): ' + @msg;
            THROW 50011, @msg, 1;
        END

        SELECT @msg = STRING_AGG(x.n, N', ') FROM
            (SELECT TOP 20 m.table_name + N'.' + m.column_name AS n FROM etl.column_manifest m
             JOIN etl.table_manifest tm ON tm.table_name = m.table_name AND tm.is_included = 1
             WHERE m.is_included = 1
               AND NOT EXISTS (SELECT 1 FROM #src_cols s WHERE s.table_name = m.table_name AND s.column_name = m.column_name)) x;
        IF @msg IS NOT NULL
        BEGIN
            SET @msg = N'Colunas do manifesto que ja nao existem na origem: ' + @msg;
            THROW 50012, @msg, 1;
        END

        -- b) sinal de "carga terminada" da origem ----------------------------------------------------
        SET @sql = N'SELECT @d = MAX([data]) FROM ' + QUOTENAME(@src) + N'.dbo.atualizacao';
        EXEC sp_executesql @sql, N'@d datetime OUTPUT', @d = @ldate OUTPUT;
        IF @ldate IS NULL THROW 50013, N'zombi.dbo.atualizacao esta vazia: a carga da origem pode nao ter terminado.', 1;
        UPDATE etl.etl_run SET atualizacao_data = @ldate WHERE run_id = @run_id;

        -- c) limpar raw_next (staging) e copiar tabela a tabela (SELECT INTO = minimamente logado) ---
        SET @sql = N'';
        SELECT @sql += N'DROP TABLE raw_next.' + QUOTENAME(name) + N';' FROM sys.tables WHERE schema_id = SCHEMA_ID(N'raw_next');
        IF LEN(@sql) > 0 EXEC (@sql);

        DECLARE c CURSOR LOCAL FAST_FORWARD FOR
            SELECT table_name FROM etl.table_manifest WHERE is_included = 1 ORDER BY table_name;
        OPEN c; FETCH NEXT FROM c INTO @t;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @cols = NULL;
            SELECT @cols = STRING_AGG(CAST(QUOTENAME(column_name) + N' AS ' + QUOTENAME(etl.fn_ascii(column_name)) AS nvarchar(max)), N', ') WITHIN GROUP (ORDER BY ordinal)
              FROM etl.column_manifest WHERE table_name = @t AND is_included = 1;
            IF @cols IS NULL BEGIN SET @msg = N'Tabela sem colunas incluidas: ' + @t; THROW 50014, @msg, 1; END

            SET @sql = N'SELECT ' + @cols + N' INTO raw_next.' + QUOTENAME(@t) + N' FROM '
                     + QUOTENAME(@src) + N'.dbo.' + QUOTENAME(@t) + N'; SET @r = @@ROWCOUNT;';
            EXEC sp_executesql @sql, N'@r bigint OUTPUT', @r = @r OUTPUT;

            INSERT etl.run_table (run_id, table_name, row_count) VALUES (@run_id, @t, @r);
            SET @tables += 1; SET @rows += @r;
            FETCH NEXT FROM c INTO @t;
        END
        CLOSE c; DEALLOCATE c;

        -- d) chaves primarias da origem -> indice clustered unico (so se todas as colunas da PK foram copiadas)
        CREATE TABLE #pk (table_name sysname COLLATE DATABASE_DEFAULT, key_ordinal int, column_name sysname COLLATE DATABASE_DEFAULT);
        SET @sql = N'INSERT #pk SELECT t.name, ic.key_ordinal, c.name FROM ' + QUOTENAME(@src) + N'.sys.tables t
            JOIN ' + QUOTENAME(@src) + N'.sys.indexes i ON i.object_id = t.object_id AND i.is_primary_key = 1
            JOIN ' + QUOTENAME(@src) + N'.sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.is_included_column = 0
            JOIN ' + QUOTENAME(@src) + N'.sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id';
        EXEC (@sql);

        SET @sql = NULL;
        SELECT @sql = STRING_AGG(CAST(N'CREATE UNIQUE CLUSTERED INDEX ' + QUOTENAME(N'CX_' + x.table_name)
                    + N' ON raw_next.' + QUOTENAME(x.table_name) + N'(' + x.cols + N');' AS nvarchar(max)), N' ')
        FROM (SELECT p.table_name,
                     STRING_AGG(QUOTENAME(etl.fn_ascii(p.column_name)), N',') WITHIN GROUP (ORDER BY p.key_ordinal) AS cols
              FROM #pk p
              WHERE EXISTS (SELECT 1 FROM sys.tables tt WHERE tt.schema_id = SCHEMA_ID(N'raw_next') AND tt.name = p.table_name)
                AND NOT EXISTS (SELECT 1 FROM #pk p2 JOIN etl.column_manifest m
                                  ON m.table_name = p2.table_name AND m.column_name = p2.column_name AND m.is_included = 0
                                WHERE p2.table_name = p.table_name)
              GROUP BY p.table_name) x;
        IF @sql IS NOT NULL EXEC (@sql);

        -- e) BD leads -> raw_next.leads (sem nome/email/tel/mensagem). Falha aqui NAO aborta o ETL, fica em aviso.
        IF DB_ID(@leads) IS NOT NULL
        BEGIN TRY
            SET @sql = N'SELECT id, site_id, [date], subsite_name, ZMID, dateTimeLead, lappid, portal_id INTO raw_next.leads FROM '
                     + QUOTENAME(@leads) + N'.dbo.leads; SET @r = @@ROWCOUNT;';
            EXEC sp_executesql @sql, N'@r bigint OUTPUT', @r = @r OUTPUT;
            CREATE CLUSTERED INDEX CX_leads_ZMID ON raw_next.leads (ZMID, id);
            INSERT etl.run_table (run_id, table_name, row_count) VALUES (@run_id, N'leads', @r);
            SET @tables += 1; SET @rows += @r;
        END TRY
        BEGIN CATCH
            SET @warn += N'leads nao carregada: ' + ERROR_MESSAGE() + N' ';
        END CATCH
        ELSE SET @warn += N'BD leads nao encontrada. ';

        -- f) a origem nao pode ter mudado a meio da copia -------------------------------------------
        SELECT @dbid2 = database_id, @cdate2 = create_date FROM sys.databases WHERE name = @src;
        IF @dbid2 IS NULL OR @dbid2 <> @dbid OR @cdate2 <> @cdate
            THROW 50015, N'A BD de origem mudou durante a copia (rename/drop). Abortado; sera repetido.', 1;

        -- g) validacao: nenhuma tabela pode encolher abaixo de @ratio da carga anterior --------------
        SELECT TOP 1 @prev = run_id FROM etl.etl_run WHERE status = 'success' ORDER BY run_id DESC;
        IF @prev IS NOT NULL
        BEGIN
            SET @msg = NULL;
            SELECT @msg = STRING_AGG(n.table_name + N' (' + CAST(p.row_count AS nvarchar(20)) + N' -> ' + CAST(n.row_count AS nvarchar(20)) + N')', N', ')
              FROM etl.run_table n JOIN etl.run_table p ON p.run_id = @prev AND p.table_name = n.table_name
             WHERE n.run_id = @run_id AND p.row_count >= 100 AND n.row_count < p.row_count * @ratio;
            IF @msg IS NOT NULL
            BEGIN
                SET @msg = N'Tabelas com quebra de linhas face a carga anterior: ' + @msg;
                THROW 50016, @msg, 1;
            END
        END

        -- h) acl.principal: utilizadores (email SSO) lidos direto da origem, nunca vao para raw -----
        SET @sql = N'
        ;WITH s AS (
            SELECT LOWER(LTRIM(RTRIM(u.email))) COLLATE DATABASE_DEFAULT AS email_norm, u.idUtilizador,
                   CAST(CASE WHEN u.ativo = 1 AND (u.dataSaida IS NULL OR u.dataSaida > CAST(SYSDATETIME() AS date)) THEN 1 ELSE 0 END AS bit) AS ativo,
                   ROW_NUMBER() OVER (PARTITION BY LOWER(LTRIM(RTRIM(u.email))) ORDER BY u.ativo DESC, u.idUtilizador) AS rn
            FROM ' + QUOTENAME(@src) + N'.dbo.utilizador u
            WHERE NULLIF(LTRIM(RTRIM(u.email)), N'''') IS NOT NULL)
        MERGE acl.principal AS t
        USING (SELECT email_norm, idUtilizador, ativo FROM s WHERE rn = 1) AS x ON t.email_norm = x.email_norm
        WHEN MATCHED THEN UPDATE SET idUtilizador = x.idUtilizador, ativo = x.ativo, updated_at = SYSDATETIME()
        WHEN NOT MATCHED BY TARGET THEN INSERT (email_norm, idUtilizador, ativo) VALUES (x.email_norm, x.idUtilizador, x.ativo)
        WHEN NOT MATCHED BY SOURCE THEN UPDATE SET ativo = 0, updated_at = SYSDATETIME();';
        EXEC (@sql);

        -- i) nenhuma view de dados pode estar sem ambito (se a lista nao estiver vazia, o swap e recusado) ----
        IF OBJECT_ID(N'etl.v_unscoped_views', N'V') IS NOT NULL
        BEGIN
            SET @msg = NULL;
            SELECT @msg = STRING_AGG(name, N', ') FROM etl.v_unscoped_views;
            IF @msg IS NOT NULL
            BEGIN
                SET @msg = N'Views sem sem ambito (acl.fn_scope_*): ' + @msg;
                THROW 50017, @msg, 1;
            END
        END

        -- j) swap atomico ------------------------------------------------------------------------------
        EXEC etl.usp_swap;

        -- k) refrescar as views sem (metadados de colunas) e validar que continuam resolviveis
        SET @sql = N'';
        SELECT @sql += N'EXEC sp_refreshview N''sem.' + REPLACE(name, N'''', N'''''') + N'''; SELECT TOP 0 * FROM sem.' + QUOTENAME(name) + N';'
          FROM sys.views WHERE schema_id = SCHEMA_ID(N'sem');
        IF LEN(@sql) > 0 EXEC (@sql);
        -- (futuro) canario pos-swap: principal sem grants tem de ver 0 linhas em cada view sem; se falhar, swap inverso.

        UPDATE etl.etl_run SET status = 'success', finished_at = SYSDATETIME(), tables_loaded = @tables, rows_loaded = @rows,
               message = NULLIF(@warn, N'') WHERE run_id = @run_id;
        IF @request_id IS NOT NULL UPDATE etl.run_request SET status = 'done' WHERE request_id = @request_id;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK;
        UPDATE etl.etl_run SET status = 'failed', finished_at = SYSDATETIME(),
               message = CONCAT(ERROR_MESSAGE(), N' (linha ', ERROR_LINE(), N')') WHERE run_id = @run_id;
        IF @request_id IS NOT NULL UPDATE etl.run_request SET status = 'failed' WHERE request_id = @request_id;
    END CATCH

    EXEC sp_releaseapplock @Resource = N'mcp_etl_run', @LockOwner = N'Session';
END
GO

-- 4) Reconciliador (rede de seguranca) ------------------------------------------------------------------
CREATE OR ALTER PROCEDURE etl.usp_reconcile
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @src sysname = (SELECT v FROM etl.config WHERE k = N'source_db'), @dbid int, @cdate datetime;
    SELECT @dbid = database_id, @cdate = create_date FROM sys.databases WHERE name = @src AND state = 0 AND user_access = 0;   -- ONLINE e MULTI_USER (durante a troca esta em SINGLE_USER)
    IF @dbid IS NULL RETURN;
    IF EXISTS (SELECT 1 FROM etl.etl_run WHERE status = 'success' AND source_database_id = @dbid AND source_create_date = @cdate) RETURN;
    IF EXISTS (SELECT 1 FROM etl.run_request WHERE status IN ('pending', 'running')) RETURN;
    IF EXISTS (SELECT 1 FROM etl.etl_run WHERE status = 'failed' AND finished_at > DATEADD(MINUTE, -2, SYSDATETIME())) RETURN;  -- nao martelar
    INSERT etl.run_request (source, detail) VALUES ('reconciler', CONCAT(N'database_id=', @dbid, N' create_date=', CONVERT(nvarchar(30), @cdate, 121)));
END
GO

-- 5) Tick: chamar de 30 em 30 s ---------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE etl.usp_tick
AS
BEGIN
    SET NOCOUNT ON;
    EXEC etl.usp_reconcile;
    DECLARE @deb int = (SELECT CAST(v AS int) FROM etl.config WHERE k = N'debounce_seconds'),
            @last datetime2(3), @rid int, @force bit = 0;
    SELECT @last = MAX(requested_at), @rid = MAX(request_id) FROM etl.run_request WHERE status = 'pending';
    IF @rid IS NULL RETURN;
    IF @last > DATEADD(SECOND, -@deb, SYSDATETIME()) RETURN;     -- ainda ha atividade (rename/drop em sequencia): esperar
    -- evento ou manual entre os pedidos agrupados => forcar (o evento "SET MULTI_USER" corre SEMPRE o ETL)
    IF EXISTS (SELECT 1 FROM etl.run_request WHERE status = 'pending' AND source IN ('event', 'manual')) SET @force = 1;
    UPDATE etl.run_request SET status = 'coalesced' WHERE status = 'pending' AND request_id < @rid;
    EXEC etl.usp_run @request_id = @rid, @force = @force;
END
GO

-- 6) Log legivel das cargas (equivalente a import_log do outro projeto): uma linha por execucao do ETL --------
--    status: success | failed | skipped | running.  disparado_por: event | reconciler | manual (de etl.run_request).
CREATE OR ALTER VIEW etl.v_etl_log AS
SELECT r.run_id,
       r.started_at,
       r.finished_at,
       DATEDIFF(MILLISECOND, r.started_at, r.finished_at) AS duration_ms,
       r.status,
       q.source        AS disparado_por,
       q.detail        AS detalhe_pedido,
       r.tables_loaded,
       r.rows_loaded,
       r.atualizacao_data,
       r.message,
       (SELECT t.table_name, t.row_count FROM etl.run_table t WHERE t.run_id = r.run_id ORDER BY t.table_name FOR JSON PATH) AS rows_por_tabela
FROM etl.etl_run r
LEFT JOIN etl.run_request q ON q.request_id = r.request_id;
GO

SELECT name FROM sys.procedures WHERE schema_id = SCHEMA_ID(N'etl') ORDER BY name;
GO
