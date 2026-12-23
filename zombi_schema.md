# Schema da BD `zombi` (referência) — extraído a 2026-12-17

Resumo condensado do DDL fornecido (tabelas, colunas, PK, FKs). SQL Server, compat. level 140, recovery SIMPLE, Service Broker DESLIGADO.
Ficheiros: `D:\BDZome\zombi_pt_20261217053001.mdf` (≈1,6 GB) e `_log.ldf` (≈0,9 GB); nomes lógicos `zombi_template`.
Utilizadores na BD: `zomeapp` (datareader), `userbi` (datareader+datawriter, sem login), `mcpserver` (datareader), `bubbleapps` (datareader).
Notas: nomes de colunas com acentos (`designação`, `descrição`, `areaConstrução`, `dataInicioContratoMediação`, `devolução`, `angariações`, `tipoTransação`). Colunas `float` para valores monetários. Tabelas sem PK: `atualizacao`, `pipeline_angariacao`, `rapel`, `rel_contacto_tipoCliente`, `rel_lead_tipoCliente`, `rel_utilizador_equipa`, `rel_utilizador_marketCenterLoja`, `zwitch`, `zwitchOn`.
**Colunas sensíveis:** `marketCenterLoja.smsPassword/smsApiKey/casayesOfficeIntegrationSecret`; `utilizador.email/telemovel/indicativo`; `lead|contacto.nome/apelido/telemovel/email`; `qualificacaoComprador.*` (dados pessoais do comprador); `angariacao.fotos*`.

## Pessoas, estrutura e acesso
- utilizador(PK idUtilizador): nome, dataEntrada, dataAniversarioCap, split int, idTipoUtilizador→tipoUtilizador, idMarketCenter→marketCenter, ativo tinyint, zwitch varchar(5), IdSponsor int, dataSaida, transferido int, idFonteContacto→fonteContacto, email, indicativo, telemovel, idUnicoRede text, fotografiaURL, parceria smallint, dataUltimoAcesso
- tipoUtilizador(idTipoUtilizador, designação)
- cargoEquipa(idcargoEquipa, nome, geral tinyint); rel_utilizador_cargoEquipa(id identity, idUtilizador→utilizador, idcargoEquipa→cargoEquipa)
- equipa(idEquipa, nome, nomeEquipa, ativo); rel_utilizador_equipa(idUtilizador→utilizador, idEquipa→equipa)
- acompanhamento(idAcompanhamento, nome, ativo); rel_utilizador_acompanhamento(id, idUtilizador→utilizador, idAcompanhamento→acompanhamento)
- marketCenter(idMarketCenter, designação) = "Business Group"
- marketCenterLoja(idMarketCenterLoja, designação, idMarketCenter→marketCenter, ativo, casayesOfficeIntegrationSecret text, smsNome, smsPassword, smsApiKey, codigoPostal, distrito, concelho, freguesia, morada, emailRecrutamento) = "Hub"
- rel_utilizador_marketCenterLoja(idUtilizador→utilizador, idMarketCenterLoja→marketCenterLoja)
- Papéis por hub (padrão repetido): marketCenter{Comprador|Especialista|Leader|Recrutamento|Responsavel|Sponsee|Sponsor}(id…, designação); marketCenterLoja{Comprador|Especialista|Leader|Recrutamento|Sponsee|Sponsor}(id…, designação, id marketCenter<Papel>→…, ativo); utilizador{Comprador|Especialista|Responsavel|Sponsee}(id…, nome, idMarketCenter<Papel>→…)

## Negócio (imóveis)
- angariacao(PK idAngariacao): ID varchar (ZMID, referência textual), idEstado→estado, idUtilizador→utilizador, dataEntrada, valor, idTipoImovel→tipoImovel, idTipoAngariacao→tipoAngariacao, idTipoNegocio→tipoNegocio, idTipologia→tipologia, idFinalidade→finalidade, idCondicaoImovel→condicaoImovel, areaTotalUtil, areaConstrução, idCertificadoEnergetico→certificadoEnergetico, dataInicio/FimContratoMediação, areaBrutaConstrução, codigoPostal, areaImplementação, areaTerreno, idConcelho→concelho, freguesia, angariacaoExterna, idConsultor→utilizador, preAngariacao, rating, regimeContratacao, empreendimento, nomeEmpreendimento text, comissao, verifiedByZome, zomenow, minimoCPCV, idLead, dataCancelamento, fotosComMarcaAgua/SemMarcaAgua nvarchar(max), descricao nvarchar(max), portaisPublicados
- alteracaoEstado(idAlteracaoEstado, idAngariacao→angariacao, idEstado→estado, data); alteracaoPreco(idAlteracaoPreco, idAngariacao→angariacao, valor, data)
- proposta(idProposta, idAngariacao→angariacao, idUtilizador→utilizador, valor, data, idEstadoProposta→estadoProposta)
- visitaConcluida(idVisitaConcluida, idAngariacao→angariacao, idUtilizadorResponsavel→utilizadorResponsavel, dataVisita)
- stockAngariacao(idStockAngariacao identity, idAngariacao→angariacao, ano, semana, dataInicio, dataFim); stockUtilizador(idem com idUtilizador→utilizador)
- vendaArrendamento(idVendaArrendamento identity, idAngariacao→angariacao, data, valor)
- income(PK idIncome): idUtilizador→utilizador, idAngariacao→angariacao, tipoNegocio varchar, valor1, split1, valor2, split2, valor3, split3, data, devolução, historico int, linhaManual bit
- Lookups: estado, estadoPipeAngariacao, estadoProposta, finalidade, condicaoImovel, certificadoEnergetico, concelho(descrição), tipoImovel(descrição), tipologia(descrição, quartos), tipoAngariacao, tipoNegocio, periodo, metodologia, banco(nome), origem, fonteContacto, tipoCliente (todas: id + designação/descrição)

## Leads, processos, pipeline
- lead(PK idLead): idUtilizador→utilizador, idOrigem→origem, data, nome, apelido, telemovel, email; contacto(idContacto, mesmos campos); rel_lead_tipoCliente(idLead→lead, idTipoCliente→tipoCliente); rel_contacto_tipoCliente(idContacto→contacto, idTipoCliente→tipoCliente)
- qualificacaoComprador(PK idQualificacaoComprador bigint): idLead→lead + ~50 colunas de preferências do comprador (valorMinimo/Maximo, financiamento, tipologias, distritos, flags bit…), idUtilizadorRegisto, dataRegisto, dataQualificacao
- movimentoResponsavelLead(id, idLead→lead, idUtilizadorResponsavel→utilizadorResponsavel, dataRegisto); apresentacaoServicosPipeline(id, idLead→lead, idUtilizadorResponsavel→utilizadorResponsavel, dataRegisto)
- processoVenda(PK idProcessoVenda): idPV, PTPV, dataCPCV, financiamento, tratadoZome, dataAceitacaoPV text, estado varchar, idUtilizador→utilizador, lado, ZMID, desconto, id_Lead_Vendedor/Comprador→lead, id_Utilizador_Venda/Compra→utilizador
- processoBancario(PK idProcessoBancario): idProcessoVenda→processoVenda, idBanco→banco, submetidoBanco, preAprovadoBanco, reprovadoBanco, aprovadoBanco, aceiteCliente, recusadoCliente, dataFatura, valorComissao, tratadoZome
- pipeline(PK id identity): idPipeline, ZMID, idUtilizador→utilizador, tipoNegocio, valorCPCV, dataCPCV, valorEscritura, dataEscritura, dataRegisto, lado, valorComissaoContratada, valorComissaoCobrada, idMetodologia→metodologia
- pre_angariacao(idPreAngariacao, idUtilizador→utilizador, idConsultor→utilizador, dataRegisto); reuniao_pre_angariacao(idReuniao, idUtilizador→utilizador, dataReuniao, dataEfectuado); pipeline_angariacao(idReuniao→reuniao_pre_angariacao, idEstado→estadoPipeAngariacao, dataAlteracao)
- recrutamento(PK idRecrutamento): dataRegisto, dataEntrevistaAgendada/Realizada, idUtilizador→utilizador, formacaoAzimuteZero, notaAzimuteZero, aptoAzimuteZero, dataAzimuteZero, idMarketCenterLojaRecrutamento→…, idFonteContacto→fonteContacto, idUtilizadorResponsavel→utilizadorResponsavel, contacto, identificadorExterno text
- formacoes(PK idInscricao): nomeformacao text, numeroInscritos, dataInicio, idMarketCenterLoja→marketCenterLoja

## Financeiro / rede
- saldo(idSaldo, idUtilizador→utilizador, valor, data); transacao(idTransacao identity, ZMID, idUtilizador→utilizador, data, tipoTransação); objetivo(idObjetivo, idUtilizador→utilizador, ano, income, angariações, data)
- zwitch(idSponsor→utilizador, idSponsee→utilizadorSponsee, idMarketCenterLojaSponsor/Sponsee→…, dataRegisto, tipo→periodo, valor, dataInicio, dataFim); zwitchOn(idUtilizador→utilizador, dataValor, valor); rapel(idLeader→utilizador, idEspecialista→utilizadorEspecialista, idMarketCenterLojaLeader/Especialista→…, dataRegisto, tipo→periodo, valor, dataInicio, dataFim)
- atualizacao(data datetime) — marca da última atualização dos dados (útil como sinal de carga)

## Índices
IX_qualificacaoComprador_idLead. Demais PKs clustered.
