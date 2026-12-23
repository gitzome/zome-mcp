/*
  15_mcp_sem_views.sql   (executar DEPOIS do 14 E DEPOIS DA 1a CARGA DO ETL: as views referenciam raw.* e o
                          SQL Server valida os nomes ao criar a view. Idempotente: CREATE OR ALTER.)

  Camada semantica: unica coisa que o LLM ve. Nomes ASCII em snake_case, FK 0 -> NULL, float -> decimal,
  descricoes (MS_Description) lidas pelo MCP (listar_vistas / descrever_vista).
  Regras de negocio aplicadas aqui (nao na carga):
    - categoria de utilizador: tipo 7 = consultor (agent lider); tipo 4 sem cargo = consultor (individual);
      tipo 4 com cargo 8 e SEM outro cargo = consultor (especialista de compradores); tipo 4 com outro cargo = staff_equipa
      (precedencia staff > consultor); restantes tipos = staff_hub
    - conta_como_pessoa = transferido = 0 e nome sem zome/vritual/virtual (consultores virtuais ficam nos factos)
    - income: historico = 0
  Ambito: toda a view de dados faz CROSS APPLY a acl.fn_scope_person / fn_scope_hub. As views de lookup sao publicas
  e ficam registadas em etl.public_view. etl.v_unscoped_views lista o que falha esta regra (o ETL recusa o swap).
*/
USE mcp;
GO
DECLARE @d sysname = DB_NAME();
IF @d <> N'mcp' RAISERROR(N'Contexto errado: DB_NAME() = %s (esperado mcp). Abortar.', 20, 1, @d) WITH LOG;
GO

-- helpers --------------------------------------------------------------------------------------------------
IF OBJECT_ID(N'etl.public_view', N'U') IS NULL
CREATE TABLE etl.public_view (name sysname NOT NULL CONSTRAINT PK_etl_public_view PRIMARY KEY);
GO
CREATE OR ALTER PROCEDURE etl.usp_set_comment @view sysname, @col sysname = NULL, @text nvarchar(3750)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @oid int = OBJECT_ID(N'sem.' + QUOTENAME(@view));
    IF @oid IS NULL RETURN;
    IF @col IS NULL
    BEGIN
        IF EXISTS (SELECT 1 FROM sys.extended_properties WHERE class = 1 AND major_id = @oid AND minor_id = 0 AND name = N'MS_Description')
            EXEC sp_updateextendedproperty N'MS_Description', @text, N'SCHEMA', N'sem', N'VIEW', @view;
        ELSE
            EXEC sp_addextendedproperty N'MS_Description', @text, N'SCHEMA', N'sem', N'VIEW', @view;
    END
    ELSE
    BEGIN
        IF EXISTS (SELECT 1 FROM sys.extended_properties ep JOIN sys.columns c ON c.object_id = ep.major_id AND c.column_id = ep.minor_id
                   WHERE ep.class = 1 AND ep.major_id = @oid AND c.name = @col AND ep.name = N'MS_Description')
            EXEC sp_updateextendedproperty N'MS_Description', @text, N'SCHEMA', N'sem', N'VIEW', @view, N'COLUMN', @col;
        ELSE
            EXEC sp_addextendedproperty N'MS_Description', @text, N'SCHEMA', N'sem', N'VIEW', @view, N'COLUMN', @col;
    END
END
GO
CREATE OR ALTER VIEW etl.v_unscoped_views AS
SELECT v.name
FROM sys.views v
WHERE v.schema_id = SCHEMA_ID(N'sem')
  AND EXISTS (SELECT 1 FROM sys.sql_expression_dependencies d WHERE d.referencing_id = v.object_id AND d.referenced_schema_name IN (N'raw', N'raw_next'))
  AND NOT EXISTS (SELECT 1 FROM sys.sql_expression_dependencies d
                  WHERE d.referencing_id = v.object_id AND d.referenced_schema_name = N'acl' AND d.referenced_entity_name LIKE N'fn[_]scope%')
  AND v.name NOT IN (SELECT name FROM etl.public_view);
GO

-- lookups publicos ----------------------------------------------------------------------------------------
CREATE OR ALTER VIEW sem.estado_angariacao AS SELECT e.idEstado AS id_estado, e.designacao AS estado FROM raw.estado e;
GO
CREATE OR ALTER VIEW sem.tipo_negocio AS SELECT t.idTipoNegocio AS id_tipo_negocio, t.designacao AS tipo_negocio FROM raw.tipoNegocio t;
GO
CREATE OR ALTER VIEW sem.tipo_imovel AS SELECT t.idTipoImovel AS id_tipo_imovel, t.descricao AS tipo_imovel FROM raw.tipoImovel t;
GO
CREATE OR ALTER VIEW sem.tipologia AS SELECT t.idTipologia AS id_tipologia, t.descricao AS tipologia, t.quartos FROM raw.tipologia t;
GO
CREATE OR ALTER VIEW sem.concelho AS SELECT c.idConcelho AS id_concelho, c.descricao AS concelho FROM raw.concelho c;
GO
CREATE OR ALTER VIEW sem.business_group AS SELECT m.idMarketCenter AS id_business_group, m.designacao AS business_group FROM raw.marketCenter m;
GO
CREATE OR ALTER VIEW sem.cargo AS SELECT c.idcargoEquipa AS id_cargo, c.nome AS cargo, c.geral FROM raw.cargoEquipa c;
GO
MERGE etl.public_view AS t
USING (VALUES (N'estado_angariacao'),(N'tipo_negocio'),(N'tipo_imovel'),(N'tipologia'),(N'concelho'),(N'business_group'),(N'cargo')) AS s(name)
ON t.name = s.name WHEN NOT MATCHED THEN INSERT (name) VALUES (s.name);
GO

-- pessoas e estrutura ---------------------------------------------------------------------------------------
CREATE OR ALTER VIEW sem.utilizador AS
SELECT u.idUtilizador                         AS id_utilizador,
       u.nome                                 AS nome,
       u.idTipoUtilizador                     AS id_tipo_utilizador,
       tu.designacao                          AS tipo_utilizador,
       CASE WHEN u.idTipoUtilizador = 7 THEN 'consultor'
            WHEN u.idTipoUtilizador = 4 AND COALESCE(c.tem_outro_cargo, 0) = 1 THEN 'staff_equipa'
            WHEN u.idTipoUtilizador = 4 THEN 'consultor'
            ELSE 'staff_hub' END              AS categoria,
       CASE WHEN u.idTipoUtilizador = 7 THEN 'agent_lider'
            WHEN u.idTipoUtilizador = 4 AND COALESCE(c.tem_outro_cargo, 0) = 1 THEN 'staff_equipa'
            WHEN u.idTipoUtilizador = 4 AND COALESCE(c.tem_cargo8, 0) = 1 THEN 'especialista_compradores'
            WHEN u.idTipoUtilizador = 4 THEN 'consultor_individual'
            ELSE 'staff_hub' END              AS subcategoria,
       NULLIF(u.idMarketCenter, 0)            AS id_business_group,
       mc.designacao                          AS business_group,
       u.ativo                                AS ativo,
       u.transferido                          AS transferido,
       CAST(CASE WHEN LOWER(COALESCE(u.nome, N'')) LIKE N'%zome%' OR LOWER(COALESCE(u.nome, N'')) LIKE N'%vritual%'
                   OR LOWER(COALESCE(u.nome, N'')) LIKE N'%virtual%' THEN 1 ELSE 0 END AS bit) AS eh_virtual,
       CAST(CASE WHEN u.transferido = 0
                  AND NOT (LOWER(COALESCE(u.nome, N'')) LIKE N'%zome%' OR LOWER(COALESCE(u.nome, N'')) LIKE N'%vritual%'
                        OR LOWER(COALESCE(u.nome, N'')) LIKE N'%virtual%') THEN 1 ELSE 0 END AS bit) AS conta_como_pessoa,
       u.dataEntrada                          AS data_entrada,
       u.dataSaida                            AS data_saida,
       u.dataAniversarioCap                   AS data_aniversario_topline,
       u.split                                AS split,
       NULLIF(u.IdSponsor, 0)                 AS id_sponsor,
       u.parceria                             AS parceria,
       u.dataUltimoAcesso                     AS data_ultimo_acesso
FROM raw.utilizador u
LEFT JOIN raw.tipoUtilizador tu ON tu.idTipoUtilizador = u.idTipoUtilizador
LEFT JOIN raw.marketCenter  mc ON mc.idMarketCenter   = u.idMarketCenter
OUTER APPLY (SELECT MAX(CASE WHEN r.idcargoEquipa = 8 THEN 1 ELSE 0 END) AS tem_cargo8,
                    MAX(CASE WHEN r.idcargoEquipa IS NOT NULL AND r.idcargoEquipa <> 8 THEN 1 ELSE 0 END) AS tem_outro_cargo
             FROM raw.rel_utilizador_cargoEquipa r WHERE r.idUtilizador = u.idUtilizador) c
CROSS APPLY acl.fn_scope_person(u.idUtilizador) s;
GO
CREATE OR ALTER VIEW sem.hub AS
SELECT l.idMarketCenterLoja AS id_hub, l.designacao AS hub, NULLIF(l.idMarketCenter, 0) AS id_business_group,
       mc.designacao AS business_group, l.ativo AS ativo, l.distrito AS distrito, l.concelho AS concelho,
       l.freguesia AS freguesia, l.codigoPostal AS codigo_postal
FROM raw.marketCenterLoja l
LEFT JOIN raw.marketCenter mc ON mc.idMarketCenter = l.idMarketCenter
CROSS APPLY acl.fn_scope_hub(l.idMarketCenterLoja) s;
GO
CREATE OR ALTER VIEW sem.utilizador_hub AS
SELECT r.idUtilizador AS id_utilizador, r.idMarketCenterLoja AS id_hub, l.designacao AS hub
FROM raw.rel_utilizador_marketCenterLoja r
LEFT JOIN raw.marketCenterLoja l ON l.idMarketCenterLoja = r.idMarketCenterLoja
CROSS APPLY acl.fn_scope_person(r.idUtilizador) s;
GO
CREATE OR ALTER VIEW sem.utilizador_cargo AS
SELECT r.idUtilizador AS id_utilizador, r.idcargoEquipa AS id_cargo, c.nome AS cargo
FROM raw.rel_utilizador_cargoEquipa r
LEFT JOIN raw.cargoEquipa c ON c.idcargoEquipa = r.idcargoEquipa
CROSS APPLY acl.fn_scope_person(r.idUtilizador) s;
GO

-- factos -------------------------------------------------------------------------------------------------------
CREATE OR ALTER VIEW sem.angariacao AS
SELECT a.idAngariacao                         AS id_angariacao,
       a.ID                                   AS zmid,
       NULLIF(a.idConsultor, 0)               AS id_consultor,
       cu.nome                                AS consultor,
       a.idEstado                             AS id_estado,
       e.designacao                           AS estado,
       a.dataEntrada                          AS data_entrada,
       a.dataCancelamento                     AS data_cancelamento,
       CAST(a.valor AS decimal(18, 2))        AS valor_eur,
       a.idTipoNegocio                        AS id_tipo_negocio,
       tn.designacao                          AS tipo_negocio,
       ti.descricao                           AS tipo_imovel,
       tl.descricao                           AS tipologia,
       co.descricao                           AS concelho,
       a.freguesia                            AS freguesia,
       a.codigoPostal                         AS codigo_postal,
       a.areaTotalUtil                        AS area_total_util_m2,
       a.areaConstrucao                       AS area_construcao_m2,
       a.areaTerreno                          AS area_terreno_m2,
       a.comissao                             AS comissao,
       CAST(a.minimoCPCV AS decimal(18, 2))   AS minimo_cpcv_eur,
       a.dataInicioContratoMediacao           AS data_inicio_contrato,
       a.dataFimContratoMediacao              AS data_fim_contrato,
       a.angariacaoExterna                    AS angariacao_externa,
       a.preAngariacao                        AS pre_angariacao,
       a.zomenow                              AS zome_now,
       a.empreendimento                       AS empreendimento,
       CAST(a.nomeEmpreendimento AS nvarchar(255)) AS nome_empreendimento,
       a.rating                               AS rating
FROM raw.angariacao a
LEFT JOIN raw.estado       e  ON e.idEstado        = a.idEstado
LEFT JOIN raw.tipoNegocio  tn ON tn.idTipoNegocio  = a.idTipoNegocio
LEFT JOIN raw.tipoImovel   ti ON ti.idTipoImovel   = a.idTipoImovel
LEFT JOIN raw.tipologia    tl ON tl.idTipologia    = a.idTipologia
LEFT JOIN raw.concelho     co ON co.idConcelho     = a.idConcelho
LEFT JOIN raw.utilizador   cu ON cu.idUtilizador   = NULLIF(a.idConsultor, 0)
CROSS APPLY acl.fn_scope_person(NULLIF(a.idConsultor, 0)) s;
GO
CREATE OR ALTER VIEW sem.income AS
SELECT i.idIncome AS id_income, i.idUtilizador AS id_utilizador, u.nome AS consultor, NULLIF(i.idAngariacao, 0) AS id_angariacao,
       i.tipoNegocio AS tipo_negocio, i.[data] AS data,
       CAST(i.valor1 AS decimal(18, 2)) AS valor1_eur, i.split1 AS split1,
       CAST(i.valor2 AS decimal(18, 2)) AS valor2_eur, i.split2 AS split2,
       CAST(i.valor3 AS decimal(18, 2)) AS valor3_eur, i.split3 AS split3,
       i.devolucao AS devolucao, i.linhaManual AS linha_manual
FROM raw.income i
LEFT JOIN raw.utilizador u ON u.idUtilizador = i.idUtilizador
CROSS APPLY acl.fn_scope_person(i.idUtilizador) s
WHERE i.historico = 0;   -- regra de negocio: income = historico 0
GO
CREATE OR ALTER VIEW sem.pedido_site AS
SELECT l.id AS id_pedido, l.dateTimeLead AS data_hora, l.ZMID AS zmid, l.site_id AS id_site, l.subsite_name AS subsite,
       l.portal_id AS id_portal, a.idAngariacao AS id_angariacao, NULLIF(a.idConsultor, 0) AS id_consultor
FROM raw.leads l
LEFT JOIN raw.angariacao a ON a.ID = l.ZMID
CROSS APPLY acl.fn_scope_person(NULLIF(a.idConsultor, 0)) s;
GO

-- descricoes (o MCP le MS_Description) ------------------------------------------------------------------------------
EXEC etl.usp_set_comment N'utilizador', NULL, N'Pessoas da rede (consultores e staff), sem email/telemovel. categoria: consultor | staff_equipa | staff_hub. Para contar pessoas usa conta_como_pessoa = 1 (exclui transferidos e consultores virtuais) e COUNT(DISTINCT id_utilizador).';
EXEC etl.usp_set_comment N'utilizador', N'categoria', N'consultor = agent lider (tipo 7) + tipo 4 sem cargo + tipo 4 so com cargo 8. staff_equipa = tipo 4 com cargo diferente de 8. staff_hub = restantes tipos.';
EXEC etl.usp_set_comment N'utilizador', N'subcategoria', N'agent_lider | consultor_individual | especialista_compradores | staff_equipa | staff_hub.';
EXEC etl.usp_set_comment N'utilizador', N'eh_virtual', N'1 = consultor virtual (nome com zome/virtual), um por hub, usado para atribuir algo ao hub sem consultor.';
EXEC etl.usp_set_comment N'hub', NULL, N'Hubs (lojas). Um hub pertence a um business group.';
EXEC etl.usp_set_comment N'utilizador_hub', NULL, N'Ligacao utilizador-hub. Um utilizador pode estar em mais de um hub: usa COUNT(DISTINCT id_utilizador).';
EXEC etl.usp_set_comment N'utilizador_cargo', NULL, N'Cargos de equipa de cada utilizador (cargo 8 = especialista de compradores).';
EXEC etl.usp_set_comment N'angariacao', NULL, N'Angariacoes de imoveis. Dono = id_consultor. zmid e a referencia textual (liga a sem.pedido_site.zmid); id_angariacao e o numerico.';
EXEC etl.usp_set_comment N'income', NULL, N'Income (faturacao do consultor) com historico = 0. Confirmar com o utilizador a logica de agregacao dos valores (valor1/2/3 e splits) antes de somar.';
EXEC etl.usp_set_comment N'pedido_site', NULL, N'Pedidos de site (leads de imoveis) da BD leads, sem nome/email/telefone. Filtrar por data_hora com intervalos [inicio, fim). Uma angariacao pode ter varios pedidos.';
GO

-- verificacao: nenhuma view de dados sem ambito
SELECT name AS view_sem_ambito FROM etl.v_unscoped_views;
GO
