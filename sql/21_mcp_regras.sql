/* 21_mcp_regras.sql  -  Documento "regras_adicionais" (area Regras da SPA). Idempotente.
   Uma regra por linha: "[x] texto" (ativa) ou "[ ] texto" (desligada). O MCP junta as ativas a obter_instrucoes. */
USE mcp;
GO
IF NOT EXISTS (SELECT 1 FROM kb.documento WHERE slug = 'regras_adicionais')
    INSERT kb.documento (slug, titulo) VALUES ('regras_adicionais', N'Regras adicionais');
GO
