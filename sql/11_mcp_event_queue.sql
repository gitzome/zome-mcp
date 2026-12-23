/*
  11_mcp_event_queue.sql   (executar DEPOIS do 10; idempotente)
  Execucao AUTOMATICA, toda dentro do SQL Server (sem SQL Agent, sem tarefa externa, sem scripts):

    EVENT NOTIFICATION (servidor: CREATE/ALTER/DROP DATABASE)  -->  fila etl.q_mcp_events (Service Broker)
        --> procedure ativada etl.usp_on_ddl_event:
              1. regista o evento e, se for o 'SET MULTI_USER' da BD-alvo (fim da troca), cria um pedido (etl.run_request);
              2. quando a fila fica quieta (debounce), chama etl.usp_tick  =>  etl.usp_run (migracao + transformacao + swap).
    TIMER do Service Broker (de 60 em 60 s) --> a mesma procedure faz a reconciliacao por polling
        (se a origem tem uma versao sem carga e o evento se perdeu, cria o pedido).

  Porque nao um DDL trigger: o DDL trigger corre DENTRO do rename/drop e um erro faria rollback de uma operacao
  que nao controlamos. A notificacao e assincrona e nao interfere.

  SEGURANCA - leitura de outra BD: uma procedure ativada corre com EXECUTE AS OWNER e, para ler a [zombi] (BD diferente,
  recriada em cada recarga, por isso nao se pode dar-lhe um utilizador la), o SQL Server exige DB dono = sysadmin (sa)
  + TRUSTWORTHY ON. Este script faz isso. Consequencia: quem for db_owner da [mcp] pode escalar para sysadmin.
  Por isso o login de runtime do servidor MCP NAO e db_owner (o servidor recusa arrancar se for).
*/
USE mcp;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- 0) Dono = sa e TRUSTWORTHY (ver nota acima) --------------------------------------------------------------
DECLARE @sa sysname = SUSER_SNAME(0x01);
DECLARE @sql nvarchar(max) = N'ALTER AUTHORIZATION ON DATABASE::mcp TO ' + QUOTENAME(@sa) + N'; ALTER DATABASE mcp SET TRUSTWORTHY ON;';
EXEC (@sql);
GO

-- 0b) debounce: 10 s apos o ultimo evento relevante (default antigo era 30)
UPDATE etl.config SET v = N'10' WHERE k = N'debounce_seconds' AND v = N'30';
GO

-- 1) Filas e servicos (antes das procedures: o RECEIVE nao tem resolucao diferida de nomes) -----------------
IF NOT EXISTS (SELECT 1 FROM sys.service_queues WHERE name = N'q_mcp_events' AND schema_id = SCHEMA_ID(N'etl'))
    CREATE QUEUE etl.q_mcp_events;
GO
IF NOT EXISTS (SELECT 1 FROM sys.services WHERE name = N'svc_mcp_events')
    CREATE SERVICE svc_mcp_events ON QUEUE etl.q_mcp_events
        ([http://schemas.microsoft.com/SQL/Notifications/PostEventNotification]);
GO
-- servico do relogio (timer de reconciliacao): dialogo da BD para si propria, na mesma fila
IF NOT EXISTS (SELECT 1 FROM sys.services WHERE name = N'svc_mcp_timer')
    CREATE SERVICE svc_mcp_timer ON QUEUE etl.q_mcp_events ([DEFAULT]);
GO
IF OBJECT_ID(N'etl.timer_dialog', N'U') IS NULL
CREATE TABLE etl.timer_dialog (
    id     tinyint          NOT NULL CONSTRAINT PK_etl_timer_dialog PRIMARY KEY CONSTRAINT CK_etl_timer_dialog CHECK (id = 1),
    handle uniqueidentifier NOT NULL
);
GO

-- 1b) (removido) etl.fn_clean_ident ja nao e usada: o gatilho e o 'SET MULTI_USER' da BD-alvo.
DROP FUNCTION IF EXISTS etl.fn_clean_ident;
GO

-- 1c) Relogio: garante o dialogo e arma o timer (60 s). @force = 1 rearma sempre. --------------------------
CREATE OR ALTER PROCEDURE etl.usp_arm_timer @force bit = 0
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @h uniqueidentifier = (SELECT handle FROM etl.timer_dialog WHERE id = 1);
    IF @h IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.conversation_endpoints WHERE conversation_handle = @h AND state IN ('SO', 'CO'))
    BEGIN
        DELETE etl.timer_dialog;      -- dialogo fechado/perdido: recriar
        SET @h = NULL;
    END
    IF @h IS NULL
    BEGIN
        BEGIN DIALOG CONVERSATION @h
            FROM SERVICE svc_mcp_timer
            TO SERVICE N'svc_mcp_timer', N'CURRENT DATABASE'
            ON CONTRACT [DEFAULT]
            WITH ENCRYPTION = OFF;
        INSERT etl.timer_dialog (id, handle) VALUES (1, @h);
        SET @force = 1;
    END
    IF @force = 1
    BEGIN
        BEGIN CONVERSATION TIMER (@h) TIMEOUT = 60;
    END
END
GO

-- 2) Procedure ativada ---------------------------------------------------------------------------------------
-- Processo real observado na instancia (2026-12-17): CREATE zombi_importacao_pt (12:00) -> DROP zombi_old_pt ->
--   zombi SET SINGLE_USER -> zombi MODIFY NAME = zombi_old_pt -> zombi_importacao_pt MODIFY NAME = zombi -> zombi SET MULTI_USER.
-- Dispara so o ultimo: "ALTER DATABASE zombi SET MULTI_USER" (13:27:56.827). Depois espera debounce_seconds (10 s) e corre o ETL.
-- Fluxo: le mensagens; fila vazia durante 5 s => se ha pedidos pendentes chama etl.usp_tick (que aplica o debounce
-- de etl.config e corre o ETL); sem pedidos pendentes => termina (volta a ser ativada pela proxima mensagem/timer).
CREATE OR ALTER PROCEDURE etl.usp_on_ddl_event
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @ch uniqueidentifier, @mt sysname, @body varbinary(max), @x xml, @n int, @poll bit, @rearm bit,
            @et sysname, @db sysname, @cmd nvarchar(max), @match bit, @ucmd nvarchar(max),
            @src sysname = (SELECT v FROM etl.config WHERE k = N'source_db');

    EXEC etl.usp_arm_timer;     -- garante o relogio (apos reinicio da instancia, erro, restauro...)

    WHILE 1 = 1
    BEGIN
        BEGIN TRY
            SET @ch = NULL; SET @mt = NULL; SET @body = NULL; SET @poll = 0; SET @rearm = 0;
            BEGIN TRAN;

            WAITFOR (
                RECEIVE TOP (1) @ch = conversation_handle, @mt = message_type_name, @body = message_body
                FROM etl.q_mcp_events
            ), TIMEOUT 5000;
            SET @n = @@ROWCOUNT;

            IF @n > 0
            BEGIN
                -- message type = .../EventNotification (PostEventNotification e o nome do CONTRATO, usado no CREATE SERVICE)
                IF @mt = N'http://schemas.microsoft.com/SQL/Notifications/EventNotification'
                BEGIN
                    SET @x   = CAST(@body AS xml);
                    SET @et  = @x.value('(/EVENT_INSTANCE/EventType)[1]',   'sysname');
                    SET @db  = @x.value('(/EVENT_INSTANCE/DatabaseName)[1]','sysname');
                    SET @cmd = @x.value('(/EVENT_INSTANCE/TSQLCommand/CommandText)[1]', 'nvarchar(max)');

                    -- GATILHO = o ULTIMO passo da troca: "ALTER DATABASE <alvo> SET MULTI_USER". So ai a BD nova (renomeada para o
                    -- nome-alvo) esta utilizavel; no rename ainda esta em SINGLE_USER. Os outros eventos (CREATE, DROP, rename,
                    -- SINGLE_USER, MULTI_USER de outras BDs) so ficam no log. Um MULTI_USER espurio na alvo e inofensivo:
                    -- a idempotencia (database_id + create_date) faz o run ser 'skipped'. O reconciliador cobre eventos perdidos.
                    SET @ucmd = UPPER(@cmd);
                    SET @match = CASE WHEN @et = N'ALTER_DATABASE' AND @db = @src AND @ucmd LIKE N'%SET%MULTI_USER%' THEN 1 ELSE 0 END;

                    INSERT etl.event_log (event_type, post_time, database_name, login_name, matched, tsql_command)
                    VALUES (@et, @x.value('(/EVENT_INSTANCE/PostTime)[1]', 'datetime2(3)'), @db,
                            @x.value('(/EVENT_INSTANCE/LoginName)[1]', 'sysname'), @match, @cmd);

                    IF @match = 1
                        INSERT etl.run_request (source, detail) VALUES ('event', CONCAT(@et, N' ', @db));
                END
                ELSE IF @mt = N'http://schemas.microsoft.com/SQL/ServiceBroker/DialogTimer'
                BEGIN
                    BEGIN CONVERSATION TIMER (@ch) TIMEOUT = 60;     -- rearma o relogio (atomico com a leitura)
                    SET @poll = 1;
                END
                ELSE IF @mt IN (N'http://schemas.microsoft.com/SQL/ServiceBroker/EndDialog',
                                N'http://schemas.microsoft.com/SQL/ServiceBroker/Error')
                BEGIN
                    END CONVERSATION @ch;
                    IF @ch = (SELECT handle FROM etl.timer_dialog WHERE id = 1)
                    BEGIN
                        DELETE etl.timer_dialog;
                        SET @rearm = 1;
                    END
                END
            END

            COMMIT;     -- o ETL nunca corre dentro da transacao do RECEIVE

            IF @rearm = 1 EXEC etl.usp_arm_timer;
            IF @poll  = 1 EXEC etl.usp_reconcile;      -- origem com versao nova e sem pedido => cria um

            IF @n = 0
            BEGIN
                -- fila quieta: se ha pedidos, o tick aplica o debounce e corre o ETL (minutos); senao, terminar
                IF EXISTS (SELECT 1 FROM etl.run_request WHERE status = 'pending')
                    EXEC etl.usp_tick;
                ELSE
                    BREAK;
            END
        END TRY
        BEGIN CATCH
            IF @@TRANCOUNT > 0 ROLLBACK;
            INSERT etl.event_log (event_type, tsql_command) VALUES (N'PROCESSOR_ERROR', CONCAT(ERROR_MESSAGE(), N' (linha ', ERROR_LINE(), N')'));
            BREAK;   -- nao ficar em loop; o proximo timer/evento reativa a procedure
        END CATCH
    END
END
GO

-- 3) Ativar a fila ------------------------------------------------------------------------------------
ALTER QUEUE etl.q_mcp_events WITH
    STATUS = ON,
    ACTIVATION (STATUS = ON, PROCEDURE_NAME = etl.usp_on_ddl_event, MAX_QUEUE_READERS = 1, EXECUTE AS OWNER);
GO
EXEC etl.usp_arm_timer @force = 1;      -- arma o relogio (a 1.a reconciliacao acontece dentro de 60 s)
GO

-- 4) Event Notification ao nivel do SERVIDOR --------------------------------------------------------
USE master;
GO
IF EXISTS (SELECT 1 FROM sys.server_event_notifications WHERE name = N'en_mcp_events')
    DROP EVENT NOTIFICATION en_mcp_events ON SERVER;
GO
DECLARE @guid nvarchar(36) = CONVERT(nvarchar(36), (SELECT service_broker_guid FROM sys.databases WHERE name = N'mcp'));
DECLARE @sql nvarchar(max) = N'
CREATE EVENT NOTIFICATION en_mcp_events
ON SERVER
FOR CREATE_DATABASE, ALTER_DATABASE, DROP_DATABASE
TO SERVICE N''svc_mcp_events'', N''' + @guid + N''';';
EXEC (@sql);
GO

SELECT name, create_date FROM sys.server_event_notifications WHERE name = N'en_mcp_events';
SELECT q.name, q.is_receive_enabled, q.is_activation_enabled
FROM mcp.sys.service_queues q WHERE q.name = N'q_mcp_events';
SELECT name, is_trustworthy_on, SUSER_SNAME(owner_sid) AS dono FROM sys.databases WHERE name = N'mcp';
GO
