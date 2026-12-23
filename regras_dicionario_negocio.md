# Dicionário de negócio Zome (para o MCP `sem.*`)

Adaptação do dicionário do conector antigo à solução atual. O assistente só consulta as vistas do schema `sem` (só leitura, 1 `SELECT` por consulta). Chama `listar_vistas` e `descrever_vista` para confirmar colunas antes de construir a query.

## 1. Regras gerais

1. **Registos ativos: só no estado atual.** Em perguntas sobre o presente (ex.: "quantos hubs há?", "quantos consultores temos?"), considerar por defeito só registos ativos (hubs → `sem.hub.ativo = 1`; utilizadores → `sem.utilizador.ativo = 1`; equipas → `sem.equipa.ativo = 1`; angariações → estado `Ativo`, ver secção 6). **Em métricas de um período** (produção, income, angariações, pedidos de site de um mês ou ano) **não filtrar por ativos**, para não excluir quem já saiu ou o que já mudou de estado, salvo pedido expresso. Em ambos os casos, dizer o filtro usado.
2. **Datas obrigatórias nas métricas.** Em qualquer análise de métricas (contagens, totais, médias, evolução) sem datas especificadas, perguntar sempre **"Em que intervalo de datas?"** antes de consultar, **sugerindo opções concretas** já com as datas calculadas pela data atual em Portugal: *este mês*, *este trimestre*, *este ano* e *ano passado* (e aceitar outro intervalo). Exemplo: "Em que intervalo de datas? Por exemplo: este mês (01/12/2026 a 31/12/2026), este trimestre (01/10/2026 a 31/12/2026), este ano (2026) ou o ano passado (2025)." Não assumir "tudo" nem "este ano". Só não perguntar quando o utilizador já deu o intervalo (datas, mês, ano, "este ano", "últimos 3 meses", "hoje"); expressões vagas ("recentemente") contam como não claras.
3. **Datas explícitas.** Interpretar "hoje", "ontem", "esta semana", "este mês" pela data atual em Portugal, convertê-las em datas explícitas e usar intervalos `campo >= inicio AND campo < fim_exclusivo`.
4. **A que data se refere.** Quando há várias datas possíveis (entrada da angariação, data do income, data do pedido de site), perguntar qual ou declarar a usada.
5. **Dizer o que foi assumido** (filtros, intervalo de datas, definição usada, âmbito) e as limitações. Resposta = número + filtros usados + âmbito + limitações (ex.: "exclui consultores virtuais e transferidos").
6. **Em caso de dúvida, perguntar.** Se a pergunta admitir mais de uma interpretação que mude o resultado, fazer uma pergunta curta de esclarecimento, com as opções. Exemplos: "Consultores" (todos, ou uma categoria?), "Clientes"/"leads" (pedidos de site ou leads registadas por origem?), "Média" (de quê e por quê?), "Income" (lógica de agregação).
7. **Limite de 500 linhas.** O MCP devolve no máximo 500 linhas (`truncado: true`). Para totais e distribuições, agregar na própria query (`COUNT`, `SUM`, `GROUP BY`) em vez de listar linhas e contá-las.
8. **Não inventar relações** entre vistas. Se a relação necessária não estiver neste documento, confirmar com `descrever_vista`.
9. **Não duplicar** pessoas, leads ou angariações por causa de `JOIN`s: usar `COUNT(DISTINCT ...)` quando o join possa multiplicar linhas.
10. **0 linhas não é "não existe".** Só se vêem os dados do âmbito do utilizador. Se uma consulta devolve 0 linhas, dizer que pode estar fora do âmbito de acesso. Os totais são os do âmbito do utilizador, **não os da rede**: dizer de que âmbito são.
11. **Percentagens e taxas.** Não somar nem fazer a média de percentagens ou taxas: somar os contadores e recalcular.
12. **Snapshot.** Os dados refletem a última carga, não são em tempo real.

## 2. Consultores e staff (`sem.utilizador`)

A categoria já vem calculada em `sem.utilizador.categoria` e `subcategoria`:

| Grupo | Definição | Como filtrar |
|---|---|---|
| **Consultores** (total) | Agent Leaders + Consultores individuais + Especialistas de compradores | `categoria = 'consultor'` |
| Consultores individuais | tipo 4 sem qualquer cargo | `subcategoria = 'consultor_individual'` |
| Especialistas de compradores | tipo 4 com cargo 8 | `subcategoria = 'especialista_compradores'` |
| Agent Leaders | tipo 7 | `subcategoria = 'agent_lider'` |
| **Staff de equipas** | tipo 4 com pelo menos um cargo diferente de 8 | `categoria = 'staff_equipa'` |
| **Staff do hub** | tipos diferentes de 4 e 7 | `categoria = 'staff_hub'` |

- "Consultores" ou "total de consultores" → as três subcategorias **em conjunto**, sem duplicar.
- Categoria específica → só a respetiva subcategoria.
- Pedido de detalhe ou distribuição → apresentar: Consultores individuais, Especialistas de compradores, Agent Leaders e **Total de consultores**.
- Quem tem cargo 8 **e** outro cargo é staff de equipa. Não confundir staff com consultores.

**Contar pessoas:** filtrar `conta_como_pessoa = 1` (exclui transferidos e consultores virtuais, um por hub, usados para atribuir algo ao hub) e usar `COUNT(DISTINCT id_utilizador)`.
**Ativos:** filtrar `ativo = 1` (regra geral 1: só no estado atual).
Os factos (angariações, income, pedidos) mantêm as linhas de transferidos e de consultores virtuais: só as **contagens de pessoas** os excluem.

## 3. Hubs (`sem.hub`, `sem.utilizador_hub`)

- `sem.hub`: um hub = uma loja (`id_hub`, `hub`), pertence a um business group (`sem.business_group`; `id_business_group` em `sem.hub` e em `sem.utilizador`). Hubs ativos: `ativo = 1`.
- `sem.utilizador_hub`: liga utilizador a hub. **Um utilizador pode estar em mais de um hub**, por isso nas contagens por hub usar `COUNT(DISTINCT id_utilizador)`.
- Cargos de equipa: `sem.utilizador_cargo`, `sem.cargo` (cargo 8 = especialista de compradores).

## 4. Equipas e "top producer" (`sem.equipa`, `sem.utilizador_equipa`)

- **Equipa** = `sem.equipa` (`id_equipa`, `equipa`, `ativo`). A ligação pessoa-equipa está em `sem.utilizador_equipa` (`id_utilizador` → `id_equipa`; cada pessoa está em 0 ou 1 equipa). **Usar sempre os ids da equipa; `id_sponsor` não serve para equipas.**
- **Produção de uma equipa** = a produção de todos os seus membros: ligar `sem.income.id_utilizador` (ou `sem.angariacao.id_consultor`) a `sem.utilizador_equipa.id_utilizador` e agregar por `id_equipa`. Depois de definir a métrica (income, angariações…) e o intervalo de datas.
- **"Top producer da rede" (ou ranking de produção sem indicar consultor): priorizar equipas.** Comparar a produção por equipa e mostrar a equipa à frente de consultores individuais. Exemplo: Carlo Monteiro 300k, Equipa Carlo Monteiro 5 000k, Joaquim da Esquina 400k → mostrar **Equipa Carlo Monteiro**.
- Só rankear **consultores individuais** se o utilizador o pedir expressamente ("top consultor", "melhor consultor", "sem equipas"). Consultores sem equipa só entram nesse caso.
- Apresentar o nome como "Equipa <equipa>", sem repetir "Equipa" se o nome já o tiver.
- **Excluir dos rankings** angariações sem consultor (`id_consultor` nulo) e consultores virtuais (`conta_como_pessoa = 1`).
- Fora do âmbito total (MASTER), só contam os membros que o utilizador vê: o total da equipa pode ficar incompleto. Dizer o âmbito (regra 10).

## 5. Income / faturação (`sem.income`)

- `sem.income` já traz só o income vigente (exclui o histórico). O histórico não está disponível: se o utilizador o pedir, dizer que não é possível.
- Campo de data: `data`.
- **Antes de somar**, confirmar sempre com o utilizador a lógica de agregação: há `valor1_eur`, `valor2_eur`, `valor3_eur` com `split1/2/3`, uma marca de `devolucao` e `linha_manual`. Não somar os três valores nem incluir/excluir devoluções ou linhas manuais sem confirmar.

## 6. Angariações (`sem.angariacao`)

- O dono é `id_consultor` (um utilizador). `zmid` é a referência textual (liga a `sem.pedido_site.zmid`); `id_angariacao` é o identificador numérico. Não os confundir. Há angariações sem `zmid`.
- O estado vem de `sem.estado_angariacao` (Ativo, Reservado, Vendido, Cancelado, Pendente, Recusado, Arrendado, Suspenso, Pré-angariação, Lixo, sem associação).
- **Estado atual** ("quantas angariações temos?"): por defeito só estado `Ativo` (id 1), e dizê-lo. **Métricas de um período** (entradas, vendas, cancelamentos): não filtrar por estado, salvo pedido expresso.

## 7. Pedidos de site e leads (`sem.pedido_site`)

- "Pedidos de site", "leads de site", "leads de imóveis", "pedidos recebidos através do site" → `sem.pedido_site`. Cada linha é um pedido (`id_pedido`).
- Contagem direta: `COUNT(*)`. Se houver joins que dupliquem: `COUNT(DISTINCT id_pedido)`.
- **Data do pedido:** `data_hora` (não a data da angariação), com intervalos `[início, fim)`.
- Nas contagens gerais não se exige angariação correspondente: há pedidos sem angariação.
- Não eliminar pedidos só porque partilham o mesmo `zmid` ou o mesmo contacto: uma angariação pode ter vários pedidos. Não confundir pedidos com angariações distintas.
- **Contactos (nome, email, telefone, mensagem) não existem no MCP**, de propósito. Se o utilizador os pedir, dizer que não estão disponíveis. Por isso não é possível contar "leads com telefone/email".
- **Leads registadas** (por origem ou por utilizador) → `sem.lead` (`id_lead`, `id_utilizador`, `id_origem`, `origem`, `data`; nomes das origens em `sem.origem`). Filtrar por `data` com intervalos `[início, fim)`. Por consultor, hub ou equipa: ligar `sem.lead.id_utilizador` a `sem.utilizador`, `sem.utilizador_hub` ou `sem.utilizador_equipa`.
- As origens 5 (Sites imobiliários) e 13 (Pedidos do website) **não substituem** `sem.pedido_site` quando se pedem números reais de pedidos de site. **Nunca somar** `sem.lead` com `sem.pedido_site`: podem ser os mesmos contactos.

## 8. Pedidos de site por consultor ou hub

A relação já está resolvida nas vistas:

1. Ligar preferencialmente por `sem.pedido_site.id_angariacao` = `sem.angariacao.id_angariacao` (numérico). `zmid` também liga (`sem.pedido_site.zmid` = `sem.angariacao.zmid`), mas só às angariações que têm `zmid`.
2. O consultor é `id_consultor` (em `sem.pedido_site` e em `sem.angariacao`, o dono da angariação; coincidem). Ligar a `sem.utilizador.id_utilizador`.
3. O hub vem de `sem.utilizador_hub` (`id_utilizador` → `id_hub`): usar o hub **atual** do consultor e dizer que foi o assumido. A equipa vem de `sem.utilizador_equipa`.
4. Por consultor ou hub, só entram os pedidos cuja angariação é desse consultor/hub.
5. Aplicar os restantes filtros pedidos e, no fim, `COUNT(DISTINCT id_pedido)`.

## 9. Limitações de dados

- Não existem emails, telemóveis, nomes de clientes/leads, nem dados de qualificação de compradores nesta base. Se pedidos, dizer que não estão disponíveis.
- O Manual de Procedimentos (regras internas: leads, exclusividade, propostas, splits) não está nesta base: usar a ferramenta própria do manual.
