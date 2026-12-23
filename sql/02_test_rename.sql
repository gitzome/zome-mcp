/*
  02_test_rename.sql  - simula o fluxo "BD nova -> drop da antiga -> rename da nova"
  Usa BDs descartaveis (zz_mcp_test_*). Executar depois do 01.
*/
USE master;
GO
-- limpeza previa
IF DB_ID(N'zz_mcp_test_new') IS NOT NULL DROP DATABASE zz_mcp_test_new;
IF DB_ID(N'zz_mcp_test')     IS NOT NULL DROP DATABASE zz_mcp_test;
IF DB_ID(N'zz_mcp_test_x')   IS NOT NULL DROP DATABASE zz_mcp_test_x;
GO
CREATE DATABASE zz_mcp_test;        -- "BD antiga"
CREATE DATABASE zz_mcp_test_new;    -- "BD nova" (ja carregada)
GO
DROP DATABASE zz_mcp_test;                                   -- drop da antiga
ALTER DATABASE zz_mcp_test_new MODIFY NAME = zz_mcp_test;    -- rename da nova para o nome da antiga  (caso 1)
GO
-- caso 2: sp_renamedb (para ver se a instancia tambem o reporta)
EXEC sp_renamedb N'zz_mcp_test', N'zz_mcp_test_x';
GO
DROP DATABASE zz_mcp_test_x;
GO
WAITFOR DELAY '00:00:03';           -- as notificacoes sao assincronas
GO
SELECT id, logged_at, event_type, post_time, database_name, login_name, is_rename, tsql_command
FROM mcp.dbo.tmp_log
ORDER BY id;
-- Esperado: CREATE_DATABASE x2, DROP_DATABASE, ALTER_DATABASE (is_rename=1), ALTER_DATABASE/sp_renamedb, DROP_DATABASE.
-- Se faltar o caso 2, sp_renamedb nao e reportado -> o reconciliador por polling cobre-o.
GO
-- Diagnostico se tmp_log estiver vazio:
-- SELECT * FROM mcp.sys.transmission_queue;           -- mensagens presas (erro de rota/servico)
-- SELECT * FROM mcp.dbo.q_ddl_events;                 -- mensagens por processar (ativacao nao correu)
-- SELECT name, is_broker_enabled FROM sys.databases WHERE name = 'mcp';
