'use strict';
// SPA de gestao de acessos do Zome MCP. Todos os dados entram no DOM como texto (nunca innerHTML) e nao ha estilos inline (CSP).
const $ = (s, el = document) => el.querySelector(s);
const ICONS = {
  user: 'M16 11a4 4 0 1 0-8 0m-3 9a7 7 0 0 1 14 0', hub: 'M3 21V8l9-5 9 5v13M9 21v-6h6v6', bg: 'M3 7h18M3 12h18M3 17h18M7 3v18M17 3v18',
  master: 'm12 3 2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.3 6.8 19.1l1-5.8L3.5 9.2l5.9-.9L12 3Z', search: 'm21 21-4.3-4.3M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0Z',
  block: 'M5.6 5.6a9 9 0 1 0 12.8 12.8A9 9 0 0 0 5.6 5.6Zm0 0 12.8 12.8', plus: 'M12 5v14M5 12h14',
};
function svg(name) { const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); s.setAttribute('viewBox', '0 0 24 24'); const p = document.createElementNS('http://www.w3.org/2000/svg', 'path'); p.setAttribute('d', ICONS[name]); s.append(p); return s; }

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') e.className = v;
    else if (k === 'bg') e.style.background = v;            // CSSOM: permitido pela CSP (ao contrario do atributo style)
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat(Infinity)) { if (kid == null || kid === false) continue; e.append(kid.nodeType ? kid : document.createTextNode(String(kid))); }
  return e;
}
const chip = (txt, cls) => h('span', { class: 'chip ' + (cls || '') }, txt);
const fmtDate = (v) => { if (!v) return ''; const d = new Date(v); return isNaN(d) ? String(v) : d.toLocaleString('pt-PT', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }); };
const fmtDay = (v) => { if (!v) return ''; const d = new Date(v); return isNaN(d) ? String(v) : d.toLocaleDateString('pt-PT'); };
const nf = (n) => (n == null ? '' : Number(n).toLocaleString('pt-PT'));
function initials(name, email) { const s = (name || email || '?').split(/[\s@.]+/).filter(Boolean); return ((s[0]?.[0] || '?') + (s[1]?.[0] || '')).toUpperCase(); }
function avatar(p, big) {
  let hash = 0; for (const c of (p.email || 'x')) hash = (hash * 31 + c.charCodeAt(0)) >>> 0;
  return h('div', { class: 'av' + (big ? ' lg' : ''), bg: `hsl(${hash % 360} 52% 42%)`, 'aria-hidden': 'true' }, initials(p.nome, p.email));
}
const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

async function api(path, method = 'GET', body) {
  const r = await fetch('/admin/api' + path, {
    method, headers: method === 'GET' ? {} : { 'X-Requested-With': 'zome-admin', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null; try { data = await r.json(); } catch { /* sem corpo */ }
  if (!r.ok) throw new Error((data && data.erro) || (r.status === 403 ? 'Acesso recusado (rede nao permitida).' : 'Erro ' + r.status));
  return data;
}
function toast(text, tipo) { const t = h('div', { class: 'toast ' + (tipo || ''), role: 'status' }, text); $('#toasts').append(t); setTimeout(() => t.remove(), tipo === 'err' ? 7000 : 3500); }
async function run(fn) { try { return await fn(); } catch (e) { toast(e.message || 'Erro inesperado', 'err'); return undefined; } }

// ---------- modal (substitui confirm/prompt) ----------
function modal({ title, body, confirm = 'Confirmar', danger, input }) {
  return new Promise(resolve => {
    const prev = document.activeElement;
    const ta = input ? h('textarea', { maxlength: 400, placeholder: input }) : null;
    const done = (v) => { root.replaceChildren(); document.removeEventListener('keydown', onKey); prev?.focus?.(); resolve(v); };
    const ok = h('button', { class: 'btn ' + (danger ? 'dng' : 'pri'), type: 'button', onclick: () => done(ta ? { text: ta.value.trim() } : true) }, confirm);
    const no = h('button', { class: 'btn', type: 'button', onclick: () => done(null) }, 'Cancelar');
    const onKey = (e) => { if (e.key === 'Escape') done(null); };
    const root = $('#modal-root');
    root.replaceChildren(h('div', { class: 'scrim', onclick: (e) => { if (e.target.classList.contains('scrim')) done(null); } },
      h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title }, h('h3', {}, title), h('p', {}, body), ta, h('div', { class: 'act' }, no, ok))));
    document.addEventListener('keydown', onKey); (ta || ok).focus();
  });
}

// ---------- estado ----------
const state = { filtro: 'ativos', hub: '', q: '', skip: 0, take: 25, sel: null, options: null };
const NIVEL = {
  consultor: { nome: 'Consultor', icon: 'user', hint: 'Vê os dados desse consultor (as suas angariações, rendimentos e pedidos).' },
  equipa: { nome: 'Equipa', icon: 'user', hint: 'Vê os dados de todas as pessoas dessa equipa (o Agente Líder e a sua equipa). Acompanha as mudanças de equipa.' },
  hub: { nome: 'Hub', icon: 'hub', hint: 'Vê tudo o que pertence a esse hub, incluindo o rendimento individual de cada consultor.' },
  bg: { nome: 'Business Group', icon: 'bg', hint: 'Vê todos os hubs e consultores desse Business Group.' },
  master: { nome: 'MASTER', icon: 'master', hint: 'Vê os dados de toda a rede e pode administrar acessos.' },
};
const FILTROS = [['ativos', 'Ativos'], ['grants', 'Com permissões'], ['master', 'Masters'], ['bloqueados', 'Bloqueados'], ['todos', 'Todos']];

// ---------- Acessos ----------
async function viewAcessos() {
  const view = $('#view');
  const stats = h('div', { class: 'stats' });
  const listCard = h('div', { class: 'card' }), detail = h('div', { class: 'card detail', id: 'detalhe' });
  view.replaceChildren(h('h1', { class: 'pg' }, 'Acessos'), h('p', { class: 'sub' }, 'Quem pode ver o quê através do MCP. As alterações têm efeito imediato.'), stats, h('div', { class: 'split' }, listCard, detail));

  const q = h('input', { type: 'search', placeholder: 'Procurar por nome, email, hub ou cargo…', value: state.q, 'aria-label': 'Procurar utilizadores' });
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Filtro' }, FILTROS.map(([k, l]) => h('button', { type: 'button', class: state.filtro === k ? 'on' : '', 'data-k': k,
    onclick: () => { state.filtro = k; state.skip = 0; load(); markSeg(); } }, l)));
  const markSeg = () => seg.querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.k === state.filtro));
  const body = h('div'), pager = h('div', { class: 'pager' });
  if (!state.options) state.options = await run(() => api('/options')) || [];
  const hubSel = h('select', { class: 'hubsel', 'aria-label': 'Filtrar por hub' }, h('option', { value: '' }, 'Todos os hubs'),
    state.options.filter(o => o.tipo === 'hub').sort((a, b) => (a.nome || '').localeCompare(b.nome || '', 'pt')).map(o => h('option', { value: String(o.id) }, o.nome)));
  hubSel.value = state.hub;
  hubSel.addEventListener('change', () => { state.hub = hubSel.value; state.skip = 0; load(); });
  listCard.append(h('div', { class: 'toolbar' }, h('div', { class: 'search' }, svg('search'), q), hubSel, seg), body, pager);
  q.addEventListener('input', debounce(() => { state.q = q.value; state.skip = 0; load(); }, 280));

  async function load() {
    body.replaceChildren(h('div', { class: 'skel' }), h('div', { class: 'skel' }), h('div', { class: 'skel' }));
    const p = await run(() => api(`/access?take=${state.take}&skip=${state.skip}&filtro=${state.filtro}${state.hub ? '&hub=' + state.hub : ''}&q=${encodeURIComponent(state.q)}`));
    if (!p) { body.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Não foi possível carregar.'), 'Verifica a ligação à base de dados.')); return; }
    if (!p.items.length) body.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Sem resultados'), 'Tenta outro nome ou muda o filtro.'));
    else body.replaceChildren(h('div', { class: 'tw' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Utilizador'), h('th', {}, 'Hub'), h('th', {}, 'Tipo / cargo'), h('th', {}, 'Estado'), h('th', { class: 'num' }, 'Permissões'))),
      h('tbody', {}, p.items.map(r => h('tr', { class: 'row' + (state.sel?.principal_id === r.principal_id ? ' sel' : ''), tabindex: 0,
        onclick: () => select(r), onkeydown: (e) => { if (e.key === 'Enter') select(r); } },
        h('td', {}, h('div', { class: 'who' }, avatar(r), h('div', { class: 't' }, h('b', {}, r.nome || '—'), h('span', {}, r.email)))),
        h('td', { class: 'sm' }, r.hubs || h('span', { class: 'mut' }, '—')), h('td', { class: 'sm' }, r.tipo ? chip(r.tipo, r.tipo === 'MASTER' ? 'gold' : '') : null, r.cargos ? h('div', { class: 'mut' }, r.cargos) : (r.tipo ? null : h('span', { class: 'mut' }, '—'))),
        h('td', {}, statusChips(r)), h('td', { class: 'num' }, r.tem_master ? chip('MASTER', 'gold') : (r.grants_ativos || '—'))))))));
    const from = p.total ? state.skip + 1 : 0, to = state.skip + p.items.length;
    pager.replaceChildren(h('span', {}, `${from}–${to} de ${nf(p.total)}`), h('div', {},
      h('button', { class: 'btn sm', type: 'button', disabled: state.skip === 0, onclick: () => { state.skip = Math.max(0, state.skip - state.take); load(); } }, '← Anterior'), ' ',
      h('button', { class: 'btn sm', type: 'button', disabled: to >= p.total, onclick: () => { state.skip += state.take; load(); } }, 'Seguinte →')));
  }
  function select(r) { state.sel = r; body.querySelectorAll('tr.row').forEach(tr => tr.classList.remove('sel')); load(); renderDetail(detail, () => load()); }

  const s = await run(() => api('/summary'));
  if (s) {
    const card = (n, l, f, d) => h('button', { type: 'button', class: 'stat click', onclick: () => { state.filtro = f; state.skip = 0; markSeg(); load(); } }, h('div', { class: 'n' }, nf(n)), h('div', { class: 'l' }, l), d ? h('div', { class: 'd' }, d) : null);
    stats.replaceChildren(card(s.ativos, 'Utilizadores ativos', 'ativos'), card(s.com_grants, 'Com permissões extra', 'grants'), card(s.masters, 'Masters', 'master'), card(s.bloqueados, 'Bloqueados', 'bloqueados'),
      h('div', { class: 'stat card' }, h('div', { class: 'n' }, s.etl ? fmtDate(s.etl.finished_at || s.etl.started_at) : '—'), h('div', { class: 'l' }, 'Última carga de dados'),
        s.etl ? h('div', { class: 'd' }, `${s.etl.status} · ${nf(s.etl.tables_loaded)} tabelas · ${nf(s.etl.rows_loaded)} linhas`) : null));
  }
  renderDetail(detail, () => load());
  await load();
}

const statusChips = (r) => h('span', {}, r.revoked ? chip('Bloqueado', 'err') : (r.ativo ? chip('Ativo', 'ok') : chip('Inativo')));

async function renderDetail(box, reload) {
  const p = state.sel;
  if (!p) { box.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Nenhum utilizador selecionado'), 'Escolhe alguém na lista para ver e editar as permissões.')); return; }
  const grantsBox = h('div');
  box.replaceChildren(
    h('div', { class: 'dh' }, avatar(p, true), h('div', { class: 't' }, h('h3', {}, p.nome || p.email), h('div', { class: 'e' }, p.email), (p.hubs || p.cargos || p.tipo) ? h('div', { class: 'e sm' }, [p.hubs ? 'Hub: ' + p.hubs : '', p.tipo ? ' · Tipo: ' + p.tipo : '', p.cargos ? ' · Cargo: ' + p.cargos : ''].join('').replace(/^ · /, '')) : null, h('div', {}, statusChips(p))),
      p.revoked ? h('button', { class: 'btn', type: 'button', onclick: () => bloquear(false) }, 'Restaurar acesso')
                : h('button', { class: 'btn dng-o', type: 'button', onclick: () => bloquear(true) }, svg('block'), 'Bloquear')),
    h('div', { class: 'sec' }, h('h2', {}, 'Permissões'), grantsBox),
    h('div', { class: 'sec', id: 'novo' }));
  await loadGrants();
  $('#novo', box).replaceChildren(...(await formGrant(p, async () => {
    const a = await run(() => api('/access?take=5&filtro=todos&q=' + encodeURIComponent(p.email)));
    const fresh = a?.items.find(i => i.principal_id === p.principal_id); if (fresh) state.sel = fresh;
    reload(); renderDetail(box, reload);
  })));

  async function loadGrants() {
    const gs = await run(() => api('/grants?principalId=' + p.principal_id));
    if (!gs) return;
    const ativos = gs.filter(g => g.estado === 'ativo'), outros = gs.filter(g => g.estado !== 'ativo');
    const card = (g) => {
      const n = NIVEL[g.nivel] || { nome: g.nivel, icon: 'user' };
      const alvo = g.nivel === 'master' ? 'Toda a rede' : (g.valor_desc || ('#' + g.valor));
      return h('div', { class: 'grant' + (g.estado === 'ativo' ? '' : ' off') },
        h('div', { class: 'ic' + (g.nivel === 'master' ? ' m' : '') }, svg(n.icon)),
        h('div', { class: 'b' }, h('b', {}, n.nome + (g.nivel === 'master' ? '' : ': ' + alvo)),
          h('div', { class: 'mut sm' }, n.hint),
          h('div', { class: 'mut sm' }, [g.valid_to ? 'Até ' + fmtDay(g.valid_to) : 'Sem data de fim', ' · por ', g.granted_by, g.motivo ? ' · “' + g.motivo + '”' : '']),
          g.estado !== 'ativo' ? h('div', {}, chip(g.estado)) : null),
        g.estado === 'ativo' ? h('button', { class: 'btn sm dng-o', type: 'button', onclick: () => revogar(g) }, 'Revogar') : null);
    };
    grantsBox.replaceChildren(...[
      ativos.length ? ativos.map(card) : h('div', { class: 'hint' }, p.id_utilizador ? 'Sem permissões extra: só vê os seus próprios dados (como consultor).' : 'Sem permissões: não vê dados.'),
      outros.length ? h('details', { class: 'sm mut' }, h('summary', {}, `Histórico (${outros.length})`), outros.map(card)) : null].flat().filter(Boolean));
  }
  async function bloquear(rev) {
    const r = await modal(rev ? { title: 'Bloquear acesso', body: `${p.nome || p.email} deixa de poder consultar o MCP, mesmo com permissões atribuídas.`, confirm: 'Bloquear', danger: true, input: 'Motivo (opcional)' }
                              : { title: 'Restaurar acesso', body: `${p.nome || p.email} volta a poder consultar o MCP.`, confirm: 'Restaurar' });
    if (!r) return;
    await run(async () => { await api(`/principals/${p.principal_id}/revoked`, 'POST', { revoked: rev, note: r.text || null });
      state.sel = { ...p, revoked: rev }; toast(rev ? 'Acesso bloqueado.' : 'Acesso restaurado.', 'ok'); reload(); renderDetail(box, reload); });
  }
  async function revogar(g) {
    if (!await modal({ title: 'Revogar permissão', body: `Remover “${(NIVEL[g.nivel]?.nome || g.nivel)}${g.valor_desc ? ': ' + g.valor_desc : ''}” de ${p.nome || p.email}? Tem efeito imediato.`, confirm: 'Revogar', danger: true })) return;
    await run(async () => { await api(`/grants/${g.grant_id}/revoke`, 'POST', {}); toast('Permissão revogada.', 'ok'); await loadGrants(); reload(); });
  }
}

async function formGrant(p, onDone) {
  if (!state.options) state.options = await run(() => api('/options')) || [];
  let nivel = 'consultor', escolhido = null;
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Tipo de permissão' }, Object.entries(NIVEL).map(([k, v]) =>
    h('button', { type: 'button', 'data-k': k, class: k === nivel ? 'on' : '', onclick: () => { nivel = k; escolhido = null; seg.querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.k === k)); renderAlvo(); } }, v.nome)));
  const alvoBox = h('div', { class: 'fld' }), hint = h('div', { class: 'hint' });
  const ate = h('input', { type: 'date', 'aria-label': 'Válida até' }), motivo = h('input', { type: 'text', maxlength: 400, placeholder: 'Ex.: pedido do diretor, cobertura de férias…' });
  const add = h('button', { class: 'btn pri', type: 'button', onclick: submit }, svg('plus'), 'Adicionar permissão');

  function picker(label, loadItems, render) {
    const input = h('input', { type: 'search', placeholder: 'Procurar…', 'aria-label': label }), ul = h('ul');
    const fill = async () => {
      const items = await loadItems(input.value.trim().toLowerCase());
      ul.replaceChildren(...(items.length ? items.map(it => { const r = render(it); return h('li', { class: escolhido?.id === r.id ? 'on' : '', onclick: () => { escolhido = r; fill(); } }, h('span', {}, r.nome), r.extra ? h('small', {}, r.extra) : null); })
        : [h('li', { class: 'none' }, 'Sem resultados')]));
    };
    input.addEventListener('input', debounce(fill, 200)); fill();
    return h('div', { class: 'picker' }, input, ul);
  }
  function renderAlvo() {
    hint.textContent = NIVEL[nivel].hint;
    if (nivel === 'master') { alvoBox.replaceChildren(); return; }
    if (nivel === 'consultor') {
      alvoBox.replaceChildren(h('label', {}, 'Consultor'), picker('Procurar consultor', async (t) => {
        if (t.length < 2) return [];
        const r = await run(() => api('/access?take=12&filtro=ativos&q=' + encodeURIComponent(t))); return (r?.items || []).filter(i => i.id_utilizador != null);
      }, i => ({ id: i.id_utilizador, nome: i.nome || i.email, extra: i.email })));
      alvoBox.querySelector('ul').replaceChildren(h('li', { class: 'none' }, 'Escreve pelo menos 2 letras do nome ou email'));
    } else {
      const tipo = nivel;
      alvoBox.replaceChildren(h('label', {}, nivel === 'hub' ? 'Hub' : nivel === 'equipa' ? 'Equipa' : 'Business Group'), picker('Procurar ' + tipo, async (t) =>
        state.options.filter(o => o.tipo === tipo && (!t || (o.nome || '').toLowerCase().includes(t))).slice(0, 80), o => ({ id: o.id, nome: o.nome, extra: '#' + o.id })));
    }
  }
  async function submit() {
    if (nivel !== 'master' && !escolhido) { toast('Escolhe primeiro ' + (nivel === 'consultor' ? 'o consultor' : nivel === 'hub' ? 'o hub' : nivel === 'equipa' ? 'a equipa' : 'o Business Group') + '.', 'err'); return; }
    const quem = p.nome || p.email;
    if (nivel === 'master' && !await modal({ title: 'Atribuir MASTER', body: `${quem} passa a ver os dados de toda a rede e a poder administrar acessos.`, confirm: 'Atribuir MASTER', danger: true })) return;
    add.disabled = true;
    await run(async () => {
      await api('/grants', 'POST', { principalId: p.principal_id, nivel, valor: nivel === 'master' ? null : Number(escolhido.id), validTo: ate.value ? ate.value + 'T23:59:59' : null, motivo: motivo.value.trim() || null });
      toast('Permissão atribuída.', 'ok'); escolhido = null; ate.value = ''; motivo.value = ''; renderAlvo(); await onDone();
    });
    add.disabled = false;
  }
  renderAlvo();
  return [h('h2', {}, 'Adicionar permissão'), h('div', { class: 'form' }, h('div', { class: 'fld' }, h('label', {}, 'Tipo'), seg), hint, alvoBox,
    h('div', { class: 'row2' }, h('div', { class: 'fld' }, h('label', {}, 'Válida até (opcional)'), ate), h('div', { class: 'fld' }, h('label', {}, 'Motivo'), motivo)), h('div', {}, add))];
}


// ---------- Manual e regras (markdown) ----------
function mdInline(text) {
  const out = []; const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*|\[[^\]]+\]\(https?:\/\/[^)\s]+\))/g; let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith('**')) out.push(h('strong', {}, t.slice(2, -2)));
    else if (t[0] === '`') out.push(h('code', {}, t.slice(1, -1)));
    else if (t[0] === '*') out.push(h('em', {}, t.slice(1, -1)));
    else { const mm = /\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/.exec(t); out.push(h('a', { href: mm[2], target: '_blank', rel: 'noopener noreferrer' }, mm[1])); }
    last = re.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}
// Renderer minimo e seguro (so constroi nos DOM; nunca innerHTML; links so http/https).
function mdRender(src) {
  const root = h('div', { class: 'md' }); const L = src.replace(/\r/g, '').split('\n'); let i = 0;
  const cells = (l) => l.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
  while (i < L.length) {
    const l = L[i];
    if (!l.trim()) { i++; continue; }
    let m;
    if (/^```/.test(l)) { const buf = []; i++; while (i < L.length && !/^```/.test(L[i])) buf.push(L[i++]); i++; root.append(h('pre', {}, h('code', {}, buf.join('\n')))); continue; }
    if ((m = /^(#{1,4})\s+(.*)$/.exec(l))) { root.append(h('h' + m[1].length, {}, mdInline(m[2]))); i++; continue; }
    if (/^(-{3,}|\*{3,})\s*$/.test(l)) { root.append(h('hr')); i++; continue; }
    if (/^\s*\|/.test(l) && i + 1 < L.length && /^\s*\|?\s*:?-{2,}/.test(L[i + 1])) {
      const head = cells(l); i += 2; const rows = [];
      while (i < L.length && /^\s*\|/.test(L[i])) rows.push(cells(L[i++]));
      root.append(h('div', { class: 'tw flat' }, h('table', {}, h('thead', {}, h('tr', {}, head.map(c => h('th', {}, mdInline(c))))), h('tbody', {}, rows.map(r => h('tr', {}, r.map(c => h('td', {}, mdInline(c)))))))));
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(l)) {
      const ord = /^\s*\d+\./.test(l); const items = [];
      while (i < L.length && /^\s*([-*]|\d+\.)\s+/.test(L[i])) { items.push(L[i].replace(/^\s*([-*]|\d+\.)\s+/, '')); i++; }
      root.append(h(ord ? 'ol' : 'ul', {}, items.map(t => h('li', {}, mdInline(t))))); continue;
    }
    if (/^>\s?/.test(l)) { const buf = []; while (i < L.length && /^>\s?/.test(L[i])) buf.push(L[i++].replace(/^>\s?/, '')); root.append(h('blockquote', {}, h('p', {}, mdInline(buf.join(' '))))); continue; }
    const buf = [];
    while (i < L.length && L[i].trim() && !/^(```|#{1,4}\s|>\s?|\s*([-*]|\d+\.)\s+|\s*\|)/.test(L[i])) buf.push(L[i++]);
    if (!buf.length) { buf.push(L[i++]); }
    root.append(h('p', {}, mdInline(buf.join(' '))));
  }
  return root;
}

const kb = { slug: 'business_rules', dirty: false };
const DOCS = [['business_rules', 'Business rules'], ['manual_procedimentos', 'Manual de procedimentos']];
window.addEventListener('beforeunload', (e) => { if (kb.dirty) { e.preventDefault(); e.returnValue = ''; } });
async function confirmLeave() {
  if (!kb.dirty) return true;
  const ok = await modal({ title: 'Alterações por guardar', body: 'Tens texto editado que ainda não foi guardado. Se saíres, perde-se.', confirm: 'Sair sem guardar', danger: true });
  if (ok) kb.dirty = false;
  return !!ok;
}

async function viewConhecimento() {
  const view = $('#view');
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Documento' }, DOCS.map(([k, l]) => h('button', { type: 'button', 'data-k': k, class: k === kb.slug ? 'on' : '',
    onclick: async () => { if (k === kb.slug || !await confirmLeave()) return; kb.slug = k; viewConhecimento(); } }, l)));
  const card = h('div', { class: 'card' });
  view.replaceChildren(h('h1', { class: 'pg' }, 'Manual e regras'),
    h('p', { class: 'sub' }, 'Texto em Markdown que o MCP entrega aos assistentes (ChatGPT, Claude…). As alterações valem logo que gravadas; cada gravação cria uma versão e nada se perde.'),
    h('div', { class: 'linha-seg' }, seg), card);
  card.replaceChildren(h('div', { class: 'skel' }), h('div', { class: 'skel' }));
  const doc = await run(() => api('/docs/' + kb.slug));
  if (!doc) { card.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Não foi possível carregar o documento.'))); return; }

  let versao = doc.versao, base = doc.conteudo || '';
  const ta = h('textarea', { spellcheck: 'true', 'aria-label': 'Texto do documento (Markdown)', placeholder: kb.slug === 'business_rules' ? 'Regras de negócio, glossário, o que perguntar antes de consultar…' : 'Como se faz cada processo na Zome…' });
  ta.value = base;
  const prev = h('div', { class: 'kprev' }), bodyEl = h('div', { class: 'kbody' }, ta);
  const nota = h('input', { type: 'text', maxlength: 400, placeholder: 'O que mudou? (opcional)', 'aria-label': 'Nota da versão' });
  const meta = h('span', { class: 'kmeta' }), count = h('span', { class: 'kmeta' }), dirtyEl = h('span', { class: 'dirty' });
  const save = h('button', { class: 'btn pri', type: 'button', onclick: gravar }, 'Guardar');
  const histBox = h('div', { class: 'khist', hidden: true });
  let previewOn = false;
  const prevBtn = h('button', { class: 'btn', type: 'button', onclick: () => { previewOn = !previewOn; bodyEl.classList.toggle('two', previewOn); prev.hidden = !previewOn; prevBtn.textContent = previewOn ? 'Esconder pré-visualização' : 'Pré-visualizar'; if (previewOn) renderPrev(); } }, 'Pré-visualizar');
  prev.hidden = true; bodyEl.append(prev);
  const histBtn = h('button', { class: 'btn', type: 'button', onclick: async () => { histBox.hidden = !histBox.hidden; if (!histBox.hidden) await loadHist(); } }, 'Histórico');
  const renderPrev = debounce(() => { if (previewOn) prev.replaceChildren(mdRender(ta.value)); }, 150);
  const refresh = () => {
    kb.dirty = ta.value !== base; dirtyEl.textContent = kb.dirty ? '● por guardar' : '';
    save.disabled = !kb.dirty; count.textContent = nf(ta.value.length) + ' caracteres';
    meta.textContent = versao ? `Versão ${versao} · ${doc.updated_by || '—'} · ${fmtDate(doc.updated_at)}` : 'Ainda sem versões guardadas';
  };
  ta.addEventListener('input', () => { refresh(); renderPrev(); });
  ta.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); if (kb.dirty) gravar(); } });

  async function gravar() {
    save.disabled = true;
    const r = await run(() => api('/docs/' + kb.slug, 'POST', { conteudo: ta.value, versaoEsperada: versao, nota: nota.value.trim() || null }));
    if (r) { toast(`Guardado (versão ${r.versao}).`, 'ok'); kb.dirty = false; viewConhecimento(); } else save.disabled = false;
  }
  async function loadHist() {
    const hs = await run(() => api(`/docs/${kb.slug}/history`));
    if (!hs) return;
    histBox.replaceChildren(hs.length ? hs.map(v => h('div', { class: 'it' }, chip('v' + v.versao, v.versao === versao ? 'ok' : ''),
      h('div', { class: 't' }, h('div', {}, v.nota || h('span', { class: 'mut' }, 'sem nota')), h('div', { class: 'mut sm' }, `${v.saved_by} · ${fmtDate(v.saved_at)} · ${nf(v.tamanho)} caracteres`)),
      v.versao === versao ? null : h('button', { class: 'btn sm', type: 'button', onclick: async () => {
        if (kb.dirty && !await modal({ title: 'Substituir o texto no editor?', body: 'O texto atual por guardar será trocado pelo da versão ' + v.versao + '.', confirm: 'Substituir', danger: true })) return;
        const d = await run(() => api(`/docs/${kb.slug}/versions/${v.versao}`)); if (!d) return;
        ta.value = d.conteudo; refresh(); renderPrev(); toast(`Versão ${v.versao} carregada no editor. Guarda para a repor como nova versão.`);
        window.scrollTo({ top: 0, behavior: 'smooth' }); } }, 'Abrir no editor'))) : h('div', { class: 'mut sm' }, 'Ainda não há versões.'));
  }

  const vazioBase = kb.slug === 'business_rules' && !versao && !(doc.conteudo || '').trim() && doc.padrao;
  card.replaceChildren(...[
    vazioBase ? h('div', { class: 'banner' }, 'Ainda não há texto guardado: o MCP está a usar o texto base que vem com o servidor. ', h('button', { class: 'btn sm', type: 'button',
      onclick: () => { ta.value = doc.padrao; refresh(); renderPrev(); toast('Texto base carregado. Revê e guarda.'); } }, 'Carregar o texto base no editor')) : null,
    h('div', { class: 'kbar' }, h('div', { class: 'grow' }, h('strong', {}, doc.titulo), ' ', meta), count, dirtyEl, prevBtn, histBtn),
    bodyEl, h('div', { class: 'kfoot' }, nota, save, h('span', { class: 'kmeta' }, 'Ctrl+S guarda')), histBox].filter(Boolean));
  refresh();
}

// ---------- Regras adicionais (uma por linha; prevalecem sobre o texto base) ----------
const parseRegras = (txt) => (txt || '').replace(/\r/g, '').split('\n').map(l => /^\[( |x|X)\]\s+(.+)$/.exec(l.trim())).filter(Boolean).map(m => ({ on: m[1].toLowerCase() === 'x', t: m[2].trim() }));
const serRegras = (rs) => rs.map(r => `[${r.on ? 'x' : ' '}] ${r.t.replace(/\s*\n\s*/g, ' ').trim()}`).join('\n');
async function viewRegras() {
  const view = $('#view'), card = h('div', { class: 'card' });
  view.replaceChildren(h('h1', { class: 'pg' }, 'Regras'),
    h('p', { class: 'sub' }, 'Regras curtas que o MCP entrega aos assistentes e que prevalecem sobre o texto base. Valem logo que gravadas; podes desligar uma regra sem a apagar e cada gravação cria uma versão.'), card);
  card.replaceChildren(h('div', { class: 'skel' }), h('div', { class: 'skel' }));
  const doc = await run(() => api('/docs/regras_adicionais'));
  if (!doc) { card.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Não foi possível carregar as regras.'))); return; }
  let versao = doc.versao; const rs = parseRegras(doc.conteudo);
  const lista = h('div', { class: 'khist' });
  const novo = h('textarea', { rows: 2, maxlength: 600, 'aria-label': 'Nova regra', placeholder: 'Ex.: As consultas incidem sempre sobre registos ativos (ex.: hubs ativos), a menos que seja pedido expressamente.' });
  const nota = h('input', { type: 'text', maxlength: 400, placeholder: 'O que mudou? (opcional)', 'aria-label': 'Nota da versão' });
  async function gravar(novas, msg) {
    const r = await run(() => api('/docs/regras_adicionais', 'POST', { conteudo: serRegras(novas), versaoEsperada: versao, nota: nota.value.trim() || msg || null }));
    if (r) { toast(`Guardado (versão ${r.versao}).`, 'ok'); viewRegras(); }
  }
  const linha = (r, i) => h('div', { class: 'it' },
    h('label', { class: 'sm' }, h('input', { type: 'checkbox', checked: r.on, 'aria-label': 'Regra ativa', onchange: (e) => gravar(rs.map((x, j) => j === i ? { ...x, on: e.target.checked } : x), (e.target.checked ? 'Ligada: ' : 'Desligada: ') + r.t.slice(0, 80)) }), ' ', r.on ? 'Ativa' : 'Desligada'),
    h('div', { class: 't' }, h('div', { class: r.on ? '' : 'mut' }, r.t)),
    h('button', { class: 'btn sm', type: 'button', onclick: async () => {
      if (await modal({ title: 'Apagar esta regra?', body: r.t, confirm: 'Apagar', danger: true })) gravar(rs.filter((_, j) => j !== i), 'Apagada: ' + r.t.slice(0, 80)); } }, 'Apagar'));
  lista.replaceChildren(...(rs.length ? rs.map(linha) : [h('div', { class: 'empty' }, h('b', {}, 'Ainda não há regras'), h('div', { class: 'mut sm' }, 'Escreve a primeira em baixo.'))]));
  card.replaceChildren(
    h('div', { class: 'kbar' }, h('div', { class: 'grow' }, h('strong', {}, `${rs.filter(r => r.on).length} ativas de ${rs.length}`), ' ',
      h('span', { class: 'kmeta' }, versao ? `Versão ${versao} · ${doc.updated_by || '—'} · ${fmtDate(doc.updated_at)}` : 'Ainda sem versões guardadas'))),
    lista, h('div', { class: 'lbl' }, 'Nova regra'), novo,
    h('div', { class: 'kfoot' }, nota, h('button', { class: 'btn pri', type: 'button', onclick: () => {
      const t = novo.value.replace(/\s*\n\s*/g, ' ').trim(); if (!t) { toast('Escreve a regra.', 'warn'); return; }
      gravar([...rs, { on: true, t }], 'Nova: ' + t.slice(0, 80)); } }, 'Adicionar regra')));
}

// ---------- listas ----------
const ACOES = { grant_add: 'Permissão atribuída', grant_revoke: 'Permissão revogada', principal_revoke: 'Acesso bloqueado', principal_restore: 'Acesso restaurado' };
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); }
  catch {   // fallback (contexto sem Clipboard API)
    const t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', ''); t.className = 'offscreen'; document.body.append(t); t.select();
    const ok = document.execCommand('copy'); t.remove(); if (!ok) throw new Error('copy');
  }
}
const copyBtn = (text) => {
  const b = h('button', { type: 'button', class: 'btn sm ghost copy', title: 'Copiar SQL', 'aria-label': 'Copiar SQL' },
    h('span', { class: 'ci', 'aria-hidden': 'true' }, '⧉'), h('span', { class: 'ct' }, 'Copiar'));
  b.onclick = async () => {
    try { await copyText(text); b.querySelector('.ct').textContent = 'Copiado'; b.classList.add('done'); toast('SQL copiado.', 'ok'); }
    catch { toast('Não foi possível copiar: seleciona o texto e usa Ctrl+C.', 'err'); return; }
    setTimeout(() => { b.querySelector('.ct').textContent = 'Copiar'; b.classList.remove('done'); }, 1800);
  };
  return b;
};
function simpleView(titulo, sub, path, cols) {
  return async () => {
    const view = $('#view'), body = h('div');
    view.replaceChildren(h('h1', { class: 'pg' }, titulo), h('p', { class: 'sub' }, sub), h('div', { class: 'card' }, body));
    body.replaceChildren(h('div', { class: 'skel' }), h('div', { class: 'skel' }), h('div', { class: 'skel' }));
    const rows = await run(() => api(path));
    if (!rows) { body.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Não foi possível carregar.'))); return; }
    body.replaceChildren(rows.length ? h('div', { class: 'tw' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c.cls === 'num' ? 'num' : '' }, c.t)))),
      h('tbody', {}, rows.map(r => h('tr', {}, cols.map(c => h('td', { class: c.cls || '' }, c.f ? c.f(r) : (r[c.k] ?? ''), c.copy && r[c.k] ? copyBtn(String(r[c.k])) : null))))))) : h('div', { class: 'empty' }, h('b', {}, 'Ainda sem registos')));
  };
}
async function viewFerramentas() {
  const view = $('#view'), body = h('div', { class: 'tools' });
  view.replaceChildren(h('h1', { class: 'pg' }, 'Ferramentas do MCP'), h('p', { class: 'sub' }, 'O que os assistentes (ChatGPT, Claude…) conseguem fazer neste servidor. A lista vem diretamente do servidor, por isso está sempre atualizada.'), body);
  body.replaceChildren(h('div', { class: 'skel' }), h('div', { class: 'skel' }));
  const d = await run(() => api('/tools'));
  if (!d) { body.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'Não foi possível carregar.'))); return; }
  const tool = t => h('div', { class: 'card tool' },
    h('div', { class: 'th' }, h('code', { class: 'tn' }, t.nome), t.soLeitura ? chip('só leitura', 'ok') : chip('altera dados', 'warn')),
    h('p', { class: 'td' }, t.descricao || h('span', { class: 'mut' }, 'Sem descrição.')),
    t.parametros.length ? h('div', { class: 'tp' }, h('div', { class: 'lbl' }, 'Parâmetros'), t.parametros.map(p => h('div', { class: 'pr' },
      h('code', {}, p.nome), h('span', { class: 'mut sm' }, p.tipo + (p.obrigatorio ? ' · obrigatório' : ' · opcional')), p.descricao ? h('div', { class: 'mut sm' }, p.descricao) : null)))
      : h('div', { class: 'mut sm' }, 'Sem parâmetros.'));
  body.replaceChildren(h('div', { class: 'lbl' }, `Ferramentas (${d.ferramentas.length})`), ...d.ferramentas.map(tool),
    d.recursos.length ? h('div', { class: 'lbl' }, `Recursos (${d.recursos.length})`) : null,
    ...d.recursos.map(r => h('div', { class: 'card tool' }, h('div', { class: 'th' }, h('code', { class: 'tn' }, r.uri), r.mime ? chip(r.mime) : null), h('p', { class: 'td' }, r.descricao || ''))));
}
const statusChip = (s) => chip(s, s === 'success' ? 'ok' : s === 'failed' ? 'err' : '');
const views = {
  acessos: viewAcessos,
  regras: viewRegras,
  conhecimento: viewConhecimento,
  ferramentas: viewFerramentas,
  alteracoes: simpleView('Alterações de acesso', 'Quem atribuiu, revogou ou bloqueou o quê (auditoria).', '/changes?top=200', [
    { t: 'Quando', f: r => fmtDate(r.at) }, { t: 'Ação', f: r => chip(ACOES[r.action] || r.action, r.action?.includes('revoke') ? 'warn' : 'pri') },
    { t: 'Utilizador', k: 'email' }, { t: 'Permissão', f: r => r.nivel ? (NIVEL[r.nivel]?.nome || r.nivel) + (r.valor != null ? ' #' + r.valor : '') : '' }, { t: 'Feito por', k: 'changed_by', cls: 'mut sm' }, { t: 'Detalhe', k: 'detail', cls: 'mut sm' }]),
  etl: simpleView('Cargas de dados', 'Cada vez que a base de dados de origem é reconstruída, os dados são copiados e preparados automaticamente.', '/etl-log?top=50', [
    { t: 'Carga', f: r => '#' + r.run_id }, { t: 'Início', f: r => fmtDate(r.started_at) }, { t: 'Duração', cls: 'num', f: r => r.duration_ms == null ? '' : (r.duration_ms / 1000).toFixed(1) + ' s' },
    { t: 'Estado', f: r => statusChip(r.status) }, { t: 'Disparada por', k: 'disparado_por' }, { t: 'Tabelas', cls: 'num', f: r => nf(r.tables_loaded) }, { t: 'Linhas', cls: 'num', f: r => nf(r.rows_loaded) }, { t: 'Mensagem', k: 'message', cls: 'mut sm' }]),
  consultas: simpleView('Consultas do MCP', 'Últimas consultas feitas por pessoas através do MCP.', '/query-log?top=100', [
    { t: 'Quando', f: r => fmtDate(r.at) }, { t: 'Utilizador', k: 'email' }, { t: 'Resultado', f: r => chip(r.result || '', r.result === 'ok' ? 'ok' : r.result ? 'warn' : '') },
    { t: 'Linhas', cls: 'num', f: r => nf(r.row_count) }, { t: 'ms', cls: 'num', f: r => nf(r.duration_ms) }, { t: 'SQL', k: 'sql_text', cls: 'mono sqlcell', copy: true }]),
};

document.querySelectorAll('#tabs button').forEach(b => b.addEventListener('click', async () => {
  if (!await confirmLeave()) return;
  document.querySelectorAll('#tabs button').forEach(x => x.classList.toggle('on', x === b)); views[b.dataset.tab]();
}));

(async () => {
  const w = await run(() => api('/whoami'));
  if (w) {
    const m = $('#modo'), a = $('#aviso');
    if (w.modo === 'sso') {
      const email = String(w.user || ''), local = email.split('@')[0] || email;
      const parts = local.split(/[._-]+/).filter(Boolean);
      const nome = parts.map(x => x.charAt(0).toUpperCase() + x.slice(1)).join(' ') || email;
      const ini = ((parts[0] || '?').charAt(0) + (parts.length > 1 ? parts[parts.length - 1].charAt(0) : '')).toUpperCase();
      const box = m.parentElement; m.remove();
      const card = document.createElement('div'); card.className = 'usercard';
      const av = document.createElement('div'); av.className = 'avatar'; av.textContent = ini; av.setAttribute('aria-hidden', 'true');
      const who = document.createElement('div'); who.className = 'who';
      const n = document.createElement('strong'); n.textContent = nome;
      const e = document.createElement('span'); e.textContent = email; e.title = email;
      who.append(n, e);
      const out = document.createElement('button'); out.type = 'button'; out.className = 'btn sm signout'; out.title = 'Terminar sessão';
      out.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4m7 14 5-5-5-5m5 5H9"/></svg>Sair';
      out.onclick = async () => { out.disabled = true; try { await api('/logout', 'POST'); } catch { /* sessão já terminada */ } document.body.textContent = 'Sessão terminada. Abre /admin para entrar de novo.'; };
      card.append(av, who, out); box.append(card);
      a.hidden = true;
    } else {
      m.textContent = 'Acesso aberto · sem login'; m.title = 'Redes permitidas: ' + w.redes + '\nAs alterações ficam registadas como ' + w.user;
      a.hidden = false; a.textContent = 'Esta página ainda não pede autenticação (só acessível a partir de redes internas). As alterações ficam registadas como “' + w.user + '”.';
    }
  }
  viewAcessos();
})();
