/* 23_sem_lead.sql  -  Leads registadas (por utilizador e origem) na camada semantica. Idempotente.
   raw.lead ja so traz idLead, idUtilizador, idOrigem, data (nome, apelido, telemovel e email estao na denylist = PII).
   sem.origem : lookup publico (raw.origem)
   sem.lead   : id, utilizador (dono; 0 passa a NULL), origem, data e mes (1.o dia do mes). Ambito: acl.fn_scope_person(idUtilizador).
   NAO sao os pedidos de site (sem.pedido_site): nunca somar as duas vistas. */
USE mcp;
GO
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO
CREATE OR ALTER VIEW sem.origem AS SELECT o.idOrigem AS id_origem, o.designacao AS origem FROM raw.origem o;
GO
IF NOT EXISTS (SELECT 1 FROM etl.public_view WHERE name = N'origem') INSERT etl.public_view (name) VALUES (N'origem');
GO
CREATE OR ALTER VIEW sem.lead AS
SELECT l.idLead AS id_lead, NULLIF(l.idUtilizador, 0) AS id_utilizador, l.idOrigem AS id_origem, o.designacao AS origem, l.data,
       DATEFROMPARTS(YEAR(l.data), MONTH(l.data), 1) AS mes
FROM raw.lead l
LEFT JOIN raw.origem o ON o.idOrigem = l.idOrigem
CROSS APPLY acl.fn_scope_person(NULLIF(l.idUtilizador, 0)) s;
GO
EXEC etl.usp_set_comment N'origem', NULL, N'Origens das leads registadas (ex.: 5 = Sites imobiliarios, 13 = Pedidos do website).';
EXEC etl.usp_set_comment N'lead', NULL, N'Leads registadas, por utilizador e origem (so id, utilizador, origem e data; sem nome, email nem telemovel). NAO sao os pedidos de site: para o numero real de pedidos de site usa sem.pedido_site. As origens 5 (Sites imobiliarios) e 13 (Pedidos do website) nao substituem sem.pedido_site. Nunca somar sem.lead com sem.pedido_site (podem ser os mesmos contactos). Filtrar por data com intervalos [inicio, fim).';
EXEC etl.usp_set_comment N'lead', N'id_utilizador', N'Utilizador a quem a lead esta associada (liga a sem.utilizador.id_utilizador).';
EXEC etl.usp_set_comment N'lead', N'data', N'Data de registo da lead.';
EXEC etl.usp_set_comment N'lead', N'mes', N'Primeiro dia do mes da data (date): usa-o para agrupar por mes (GROUP BY mes) em vez de funcoes sobre data.';
GO
SELECT name AS view_sem_ambito FROM etl.v_unscoped_views;
GO
