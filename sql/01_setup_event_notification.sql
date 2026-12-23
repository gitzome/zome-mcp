/*
  01_setup_event_notification.sql   (SQL Server, executar como sysadmin / CONTROL SERVER)
  Idempotente: pode ser corrido varias vezes.

  O que cria:
    - BD [mcp] com Service Broker ativo
    - dbo.tmp_log                       : registo dos eventos de BD (create / alter / drop), com flag is_rename
    - fila + servico (Service Broker)   : recebem as Event Notifications de SERVIDOR
    - dbo.usp_process_ddl_events        : procedure ativada pela fila, escreve em tmp_log
    - EVENT NOTIFICATION en_mcp_db_ddl  : CREATE_DATABASE, ALTER_DATABASE, DROP_DATABASE (assincrona: nao pode
                                          fazer rollback do rename/drop de quem os executa)

  Nota: regista TODOS os ALTER_DATABASE (inclui SET options) e marca is_rename=1 quando o comando contem
  MODIFY NAME ou sp_renamedb. Assim o teste mostra o que a instancia realmente envia num rename.
*/
USE master;
GO
IF DB_ID(N'mcp') IS NULL CREATE DATABASE mcp;
GO
IF (SELECT is_broker_enabled FROM sys.databases WHERE name = N'mcp') = 0
    ALTER DATABASE mcp SET ENABLE_BROKER WITH ROLLBACK IMMEDIATE;
GO
USE mcp;
GO
-- Guarda: se o cliente ignorar USE/GO, parar aqui em vez de criar objetos na BD errada
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- 1) Tabela de log -----------------------------------------------------------------------------
IF OBJECT_ID(N'dbo.tmp_log', N'U') IS NULL
CREATE TABLE dbo.tmp_log (
    id            int IDENTITY(1,1) CONSTRAINT PK_tmp_log PRIMARY KEY,
    logged_at     datetime2(3)  NOT NULL CONSTRAINT DF_tmp_log_at DEFAULT (SYSDATETIME()),
    event_type    sysname       NOT NULL,
    post_time     datetime2(3)  NULL,          -- hora do evento na origem
    database_name sysname       NULL,          -- BD a que o evento se refere
    login_name    sysname       NULL,
    is_rename     bit           NOT NULL CONSTRAINT DF_tmp_log_rn DEFAULT (0),
    tsql_command  nvarchar(max) NULL,
    event_xml     xml           NULL
);
GO

-- 2) Fila + servico (tem de existir ANTES da procedure: o RECEIVE nao tem resolucao diferida de nomes) ---
IF NOT EXISTS (SELECT 1 FROM sys.service_queues WHERE name = N'q_ddl_events')
    CREATE QUEUE dbo.q_ddl_events;
GO
IF NOT EXISTS (SELECT 1 FROM sys.services WHERE name = N'svc_ddl_events')
    CREATE SERVICE svc_ddl_events ON QUEUE dbo.q_ddl_events
        ([http://schemas.microsoft.com/SQL/Notifications/PostEventNotification]);
GO

-- 3) Procedure que le a fila e escreve no log -----------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.usp_process_ddl_events
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @ch uniqueidentifier, @mt sysname, @body varbinary(max), @x xml, @cmd nvarchar(max), @n int;

    WHILE 1 = 1
    BEGIN
        BEGIN TRY
            BEGIN TRAN;
            SET @ch = NULL; SET @mt = NULL; SET @body = NULL;

            WAITFOR (
                RECEIVE TOP (1)
                    @ch   = conversation_handle,
                    @mt   = message_type_name,
                    @body = message_body
                FROM dbo.q_ddl_events
            ), TIMEOUT 2000;
            SET @n = @@ROWCOUNT;

            IF @n = 0 BEGIN ROLLBACK; BREAK; END

            -- message type = .../EventNotification (PostEventNotification e o nome do CONTRATO, usado no CREATE SERVICE)
            IF @mt = N'http://schemas.microsoft.com/SQL/Notifications/EventNotification'
            BEGIN
                SET @x   = CAST(@body AS xml);
                SET @cmd = @x.value('(/EVENT_INSTANCE/TSQLCommand/CommandText)[1]', 'nvarchar(max)');

                INSERT dbo.tmp_log (event_type, post_time, database_name, login_name, is_rename, tsql_command, event_xml)
                VALUES (
                    @x.value('(/EVENT_INSTANCE/EventType)[1]',    'sysname'),
                    @x.value('(/EVENT_INSTANCE/PostTime)[1]',     'datetime2(3)'),
                    @x.value('(/EVENT_INSTANCE/DatabaseName)[1]', 'sysname'),
                    @x.value('(/EVENT_INSTANCE/LoginName)[1]',    'sysname'),
                    CASE WHEN @x.value('(/EVENT_INSTANCE/EventType)[1]', 'sysname') = N'ALTER_DATABASE'
                              AND (UPPER(@cmd) LIKE N'%MODIFY%NAME%' OR UPPER(@cmd) LIKE N'%SP_RENAMEDB%')
                         THEN 1 ELSE 0 END,
                    @cmd,
                    @x
                );
            END
            ELSE IF @mt IN (N'http://schemas.microsoft.com/SQL/ServiceBroker/EndDialog',
                            N'http://schemas.microsoft.com/SQL/ServiceBroker/Error')
                END CONVERSATION @ch;

            COMMIT;
        END TRY
        BEGIN CATCH
            IF @@TRANCOUNT > 0 ROLLBACK;
            -- mensagem veneno: nao deixar o ciclo em loop infinito
            INSERT dbo.tmp_log (event_type, tsql_command) VALUES (N'PROCESSOR_ERROR', ERROR_MESSAGE());
            BREAK;
        END CATCH
    END
END
GO

-- 3b) Ativar a fila com a procedure -------------------------------------------------------------
ALTER QUEUE dbo.q_ddl_events WITH
    STATUS = ON,
    ACTIVATION (STATUS = ON,
                PROCEDURE_NAME = dbo.usp_process_ddl_events,
                MAX_QUEUE_READERS = 1,
                EXECUTE AS OWNER);
GO

-- 4) Event Notification ao nivel do SERVIDOR -----------------------------------------------------
USE master;
GO
IF EXISTS (SELECT 1 FROM sys.server_event_notifications WHERE name = N'en_mcp_db_ddl')
    DROP EVENT NOTIFICATION en_mcp_db_ddl ON SERVER;
GO
DECLARE @guid nvarchar(36) = CONVERT(nvarchar(36), (SELECT service_broker_guid FROM sys.databases WHERE name = N'mcp'));
DECLARE @sql nvarchar(max) = N'
CREATE EVENT NOTIFICATION en_mcp_db_ddl
ON SERVER
FOR CREATE_DATABASE, ALTER_DATABASE, DROP_DATABASE
TO SERVICE N''svc_ddl_events'', N''' + @guid + N''';';
EXEC (@sql);
GO

-- Verificacao rapida
SELECT name, create_date FROM sys.server_event_notifications WHERE name = N'en_mcp_db_ddl';
SELECT name, is_broker_enabled FROM sys.databases WHERE name = N'mcp';
GO
