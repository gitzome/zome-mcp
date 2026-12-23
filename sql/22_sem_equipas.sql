/* 22_sem_equipas.sql  -  Equipas na camada semantica (para "top producer": equipas antes de consultores). Idempotente.
   sem.equipa           : equipas (id = raw.equipa.idEquipa; NAO usar id_sponsor para equipas)
   sem.utilizador_equipa: liga utilizador -> equipa (raw.rel_utilizador_equipa; cada pessoa esta em 1 equipa)
   Ambito: as duas views passam por acl.fn_scope_person. Fora do ambito total (MASTER), o total de uma equipa so inclui os membros visiveis. */
USE mcp;
GO
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO
CREATE OR ALTER VIEW sem.equipa AS
SELECT e.idEquipa AS id_equipa, e.nomeEquipa AS equipa, e.nome AS nome, e.ativo
FROM raw.equipa e
WHERE EXISTS (SELECT 1 FROM raw.rel_utilizador_equipa r CROSS APPLY acl.fn_scope_person(r.idUtilizador) s WHERE r.idEquipa = e.idEquipa);
GO
CREATE OR ALTER VIEW sem.utilizador_equipa AS
SELECT r.idUtilizador AS id_utilizador, r.idEquipa AS id_equipa, e.nomeEquipa AS equipa
FROM raw.rel_utilizador_equipa r
LEFT JOIN raw.equipa e ON e.idEquipa = r.idEquipa
CROSS APPLY acl.fn_scope_person(r.idUtilizador) s;
GO
EXEC etl.usp_set_comment N'equipa', NULL, N'Equipas da rede (id_equipa = raw.equipa; nunca usar id_sponsor para equipas). equipa = nome a mostrar (ex.: "Equipa " + equipa); nome = nome base. Ver utilizador_equipa para os membros.';
EXEC etl.usp_set_comment N'equipa', N'ativo', N'1 = equipa ativa.';
EXEC etl.usp_set_comment N'utilizador_equipa', NULL, N'Ligacao utilizador-equipa (cada pessoa esta em 0 ou 1 equipa). Para a producao de uma equipa: junta income.id_utilizador ou angariacao.id_consultor a utilizador_equipa.id_utilizador e agrega por id_equipa. Fora do ambito total, so contam os membros visiveis.';
GO
SELECT name AS view_sem_ambito FROM etl.v_unscoped_views;
GO
