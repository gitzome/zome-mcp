/* 99_cleanup.sql - remove tudo o que o 01 criou (a event notification e a BD mcp) */
USE master;
GO
IF EXISTS (SELECT 1 FROM sys.server_event_notifications WHERE name = N'en_mcp_db_ddl')
    DROP EVENT NOTIFICATION en_mcp_db_ddl ON SERVER;
GO
IF EXISTS (SELECT 1 FROM sys.server_event_notifications WHERE name = N'en_mcp_events')
    DROP EVENT NOTIFICATION en_mcp_events ON SERVER;
GO
IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = N'mcp_etl_tick')
    EXEC msdb.dbo.sp_delete_job @job_name = N'mcp_etl_tick';
GO
IF DB_ID(N'mcp') IS NOT NULL
BEGIN
    ALTER DATABASE mcp SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE mcp;
END
GO
