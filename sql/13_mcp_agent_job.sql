/*
  13_mcp_agent_job.sql   (NAO NECESSARIO - alternativa opcional)
  Desde o script 11 a execucao e automatica dentro do SQL Server (procedure ativada pela fila + timer do Service Broker).
  Este job do SQL Agent so serve se preferires agendar etl.usp_tick de fora; nao corras os dois "por habito":
  o applock em etl.usp_run garante um run de cada vez, mas e redundante.
*/
USE msdb;
GO
IF SERVERPROPERTY('EngineEdition') = 4
BEGIN
    PRINT N'SQL Server Express: sem Agent. Usar um worker externo para chamar mcp.etl.usp_tick.';
    RETURN;
END
GO
IF EXISTS (SELECT 1 FROM dbo.sysjobs WHERE name = N'mcp_etl_tick')
    EXEC dbo.sp_delete_job @job_name = N'mcp_etl_tick';
GO
EXEC dbo.sp_add_job @job_name = N'mcp_etl_tick', @enabled = 1, @description = N'ETL zombi -> mcp (debounce + reconciliador)';
EXEC dbo.sp_add_jobstep @job_name = N'mcp_etl_tick', @step_name = N'tick', @subsystem = N'TSQL',
     @database_name = N'mcp', @command = N'EXEC etl.usp_tick;';
EXEC dbo.sp_add_jobschedule @job_name = N'mcp_etl_tick', @name = N'cada_30s',
     @freq_type = 4, @freq_interval = 1, @freq_subday_type = 2, @freq_subday_interval = 30;
EXEC dbo.sp_add_jobserver @job_name = N'mcp_etl_tick';
GO
SELECT name, enabled FROM dbo.sysjobs WHERE name = N'mcp_etl_tick';
GO
