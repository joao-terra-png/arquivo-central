{
// Arquivo Central de Casos: todo o conteúdo vem criptografado (AES-GCM).
// Código do caso, senhas dos terminais e respostas nunca aparecem em texto puro.
const SALT = 'arquivo-central-v1', ITER = 120000;
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const norm = s => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function kdf(secret, label) {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(SALT + '|' + label), iterations: ITER },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function decryptBytes(key, buf) {
  const u = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12));
}
async function fetchBin(path) {
  const r = await fetch(path);
  if (!r.ok) throw new Error('404');
  return b64((await r.text()).trim()).buffer;
}
async function openBundle(path, secret, label) {
  const buf = await fetchBin(path);
  const key = await kdf(secret, label);
  return JSON.parse(dec.decode(await decryptBytes(key, buf)));
}
async function mediaUrl(m) {
  const key = await crypto.subtle.importKey('raw', b64(m.k), 'AES-GCM', false, ['decrypt']);
  const plain = await decryptBytes(key, await fetchBin(m.f));
  return URL.createObjectURL(new Blob([plain], { type: m.mime }));
}

// ---------- memória local (só conveniência)
const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem('arq:' + k)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem('arq:' + k, JSON.stringify(v)); } catch {} }
};

// ---------- montagem segura de elementos
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else e.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null) e.append(c);
  return e;
}
function mediaBox(m, legenda) {
  const box = el('div');
  const btn = el('button', { type: 'button', class: 'ghost' }, m.mime.startsWith('image') ? 'Revelar imagem' : 'Abrir evidência');
  btn.addEventListener('click', async () => {
    btn.disabled = true; btn.textContent = 'Descriptografando…';
    try {
      const url = await mediaUrl(m);
      let node;
      if (m.mime.startsWith('audio')) node = el('audio', { controls: '', src: url, preload: 'metadata' });
      else if (m.mime.startsWith('video')) node = el('video', { controls: '', src: url, playsinline: '' });
      else node = el('img', { src: url, alt: legenda || 'evidência' });
      btn.replaceWith(node);
      if (node.play) node.play().catch(() => {});
    } catch { btn.disabled = false; btn.textContent = 'Falhou. Tentar de novo'; }
  });
  box.append(btn);
  if (legenda) box.append(el('figcaption', { text: legenda }));
  return box;
}
function transcript(lines) {
  if (!lines?.length) return null;
  const d = el('details', { class: 'transcript' }, el('summary', { text: 'Ler transcrição' }));
  for (const [who, txt] of lines) {
    if (!who) d.append(el('p', { class: 'sfx', text: txt }));
    else d.append(el('p', {}, el('b', { text: who + ': ' }), txt));
  }
  return d;
}
function renderBlocks(blocks) {
  const wrap = el('div', { class: 'content' });
  for (const b of blocks) {
    if (b.t === 'h') wrap.append(el('h4', { text: b.text }));
    else if (b.t === 'p') wrap.append(el('p', { text: b.text }));
    else if (b.t === 'letter') wrap.append(el('div', { class: 'letter', text: b.text }));
    else if (b.t === 'table') {
      const t = el('table', { class: 'stack' },
        el('thead', {}, el('tr', {}, b.cols.map(c => el('th', { text: c })))),
        el('tbody', {}, b.rows.map(r => el('tr', {}, r.map((c, i) => el('td', { text: c, 'data-l': b.cols[i] }))))));
      wrap.append(el('div', { class: 'scroll' }, t));
    } else if (b.t === 'email') {
      wrap.append(el('div', { class: 'email' },
        el('div', { class: 'hd', text: `De: ${b.de} · Para: ${b.para} · ${b.data}` }),
        el('div', { class: 'subj', text: b.assunto }),
        el('div', { text: b.corpo })));
    } else if (b.media) {
      wrap.append(el('figure', {}, mediaBox(b.media, b.legenda), transcript(b.transcricao)));
    }
  }
  return wrap;
}

// ---------- abrir caso
let current = null;
async function openCase(code, { quiet } = {}) {
  const cn = norm(code);
  if (!cn) return false;
  try {
    const name = 'data/c-' + (await sha(`${SALT}|case|${cn}`)).slice(0, 24) + '.txt';
    const c = await openBundle(name, cn, 'case');
    current = { c, cn };
    const recent = store.get('recent', []).filter(r => r.cn !== cn);
    recent.unshift({ cn, codigo: c.codigo, titulo: c.titulo });
    store.set('recent', recent.slice(0, 12));
    renderCase();
    if (location.hash.slice(1) !== cn) history.replaceState(null, '', '#' + slug(c.codigo));
    return true;
  } catch (e) {
    if (!quiet) $('code-msg').textContent = 'Nenhum caso com esse código no arquivo. Confira a capa do dossiê.';
    return false;
  }
}
const slug = code => String(code).toLowerCase().replace(/[^a-z0-9]+/g, '-');

const ansNorm = (q, v) => q.tipo === 'hora' ? v.replace(/\D/g, '').padStart(4, '0') : norm(v);
const caseState = () => store.get('case:' + current.cn, { solved: false, tries: 0, terms: {}, fases: {} });

function renderCase() {
  const { c, cn } = current;
  const st = caseState(); st.fases = st.fases || {};
  const v = $('case'); v.replaceChildren();
  $('home').hidden = true; v.hidden = false; window.scrollTo(0, 0);
  document.title = `Caso ${c.numero} · ${c.titulo}`;
  v.append(el('div', { class: 'case-head' },
    el('div', {},
      el('div', { class: 'case-meta', text: `Caso ${c.numero} · ${c.codigo} · ${c.local} · ${c.data}` }),
      el('h1', { text: c.titulo }),
      el('div', { class: 'case-meta', text: `${c.subtitulo} · Dificuldade: ${c.dificuldade}` + (c.fases.length ? ` · ${c.fases.length + 1} partes` : '') })),
    el('div', { class: 'stamp2' + (st.solved ? ' ok' : ''), id: 'case-stamp', text: st.solved ? 'CASO ENCERRADO' : 'EM INVESTIGAÇÃO' })));
  v.append(el('div', { id: 'phases' }));
  v.append(el('div', { class: 'blk' }, el('button', { type: 'button', class: 'giveup', id: 'giveup' }, 'Abrir o envelope da solução')), el('div', { id: 'sol' }));
  $('giveup').addEventListener('click', () => { $('dlg').hidden = false; $('dlg-input').value = ''; $('dlg-input').focus(); });
  renderPhase({ ...c, id: 'parte-1', titulo: c.fases.length ? c.parte1 : '' }, 0);
  restorePhases(st);
  if (st.solved || st.gaveUp) showSolution();
}

async function restorePhases(st) {
  for (const id of current.c.fases) {
    if (!st.fases[id] || document.querySelector(`[data-phase="${id}"]`)) { if (!st.fases[id]) break; continue; }
    try { await loadPhase(id, st.fases[id]); } catch { break; }
  }
}
async function loadPhase(id, keyB64) {
  const key = await crypto.subtle.importKey('raw', b64(keyB64), 'AES-GCM', false, ['decrypt']);
  const name = 'data/f-' + (await sha(`${SALT}|fase|${current.cn}|${id}`)).slice(0, 24) + '.txt';
  const ph = JSON.parse(dec.decode(await decryptBytes(key, await fetchBin(name))));
  renderPhase(ph, current.c.fases.indexOf(id) + 1);
}

function renderPhase(ph, idx) {
  const { c, cn } = current;
  if (document.querySelector(`[data-phase="${ph.id}"]`)) return;
  const st = caseState(); st.fases = st.fases || {};
  const last = idx === c.fases.length;
  const sec = el('section', { class: 'phase', 'data-phase': ph.id });
  if (ph.titulo) sec.append(el('h2', { class: 'phase-h', text: `Parte ${idx + 1} · ${ph.titulo}` }));
  if (ph.briefing?.length) sec.append(el('div', { class: 'brief' }, ph.briefing.map(p => el('p', { text: p }))));
  if (ph.evidencias?.length) sec.append(el('section', { class: 'blk' },
    el('h2', { text: 'Evidências digitais' }),
    el('p', { class: 'sub', text: 'Material que não cabe no papel. Abra quando o dossiê pedir, ou quando quiser.' }),
    el('div', { class: 'grid' }, ph.evidencias.map(e => el('article', { class: 'ev' },
      el('span', { class: 'tag', text: e.id }), el('h3', { text: e.titulo }), el('p', { text: e.descricao }), mediaBox(e.media), transcript(e.transcricao))))));
  if (ph.terminais?.length) sec.append(el('section', { class: 'blk' },
    el('h2', { text: 'Portas trancadas' }),
    el('p', { class: 'sub', text: 'Nem tudo foi aberto pela perícia. As chaves estão em algum lugar do material.' }),
    el('div', { class: 'grid' }, ph.terminais.map(t => terminal(t, st)))));
  const qid = q => `ans-${ph.id}-${q.id}`;
  const form = el('form', { class: 'report' },
    el('h2', { text: last ? 'Relatório final' : `Relatório da parte ${idx + 1}` }),
    el('p', { text: last ? 'Responda tudo de uma vez. O arquivo diz quantas respostas estão certas, não quais.' : 'Acerte tudo para destravar a próxima parte. O arquivo diz quantas estão certas, não quais.' }),
    ph.perguntas.map(q => {
      const id = qid(q);
      const input = q.tipo === 'escolha'
        ? el('select', { id, name: id }, el('option', { value: '', text: 'Escolha…' }), q.opcoes.map(o => el('option', { value: o, text: o })))
        : el('input', { id, name: id, placeholder: q.tipo === 'hora' ? 'HH:MM' : 'Resposta', inputmode: q.tipo === 'hora' ? 'numeric' : 'text', autocomplete: 'off' });
      return el('div', { class: 'q' }, el('label', { for: id, text: q.texto }), input);
    }),
    el('div', { class: 'row' }, el('button', { type: 'submit' }, last ? 'Entregar relatório' : 'Conferir e avançar')),
    el('p', { class: 'result', role: 'status' }));
  sec.append(el('section', { class: 'blk' }, form));
  $('phases').append(sec);
  const saved = store.get('ans:' + cn, {});
  for (const q of ph.perguntas) if (saved[qid(q)]) $(qid(q)).value = saved[qid(q)];
  form.addEventListener('input', () => {
    const a = store.get('ans:' + cn, {}); for (const q of ph.perguntas) a[qid(q)] = $(qid(q)).value; store.set('ans:' + cn, a);
  });
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    const r = form.querySelector('.result');
    const vals = ph.perguntas.map(q => $(qid(q)).value);
    if (vals.some(x => !x)) { r.className = 'result bad'; r.textContent = 'Responda todas as perguntas antes de entregar.'; return; }
    let ok = 0;
    for (const [i, q] of ph.perguntas.entries()) if (q.hashes.includes(await sha(`${SALT}|q|${cn}|${q.id}|${ansNorm(q, vals[i])}`))) ok++;
    const s2 = caseState(); s2.tries++; s2.fases = s2.fases || {};
    if (ok < ph.perguntas.length) {
      store.set('case:' + cn, s2);
      r.className = 'result bad'; r.textContent = `${ok} de ${ph.perguntas.length} respostas certas. Tentativa nº ${s2.tries}. Volte às provas.`;
      return;
    }
    r.className = 'result good';
    if (last) {
      r.textContent = `Todas as ${ok} respostas estão certas. Caso encerrado.`;
      s2.solved = true; store.set('case:' + cn, s2);
      $('case-stamp').textContent = 'CASO ENCERRADO'; $('case-stamp').classList.add('ok');
      showSolution();
    } else {
      const next = c.fases[idx];
      const combo = ph.perguntas.map((q, i) => ansNorm(q, vals[i])).join('|');
      const lab = `k|${cn}|${next}`;
      const w = await openBundle('data/k-' + (await sha(`${SALT}|${lab}|${combo}`)).slice(0, 24) + '.txt', combo, lab);
      s2.fases[next] = w.key; store.set('case:' + cn, s2);
      r.textContent = `Tudo certo. A parte ${idx + 2} foi destravada logo abaixo.`;
      await loadPhase(next, w.key);
      document.querySelector(`[data-phase="${next}"]`)?.scrollIntoView({ behavior: 'smooth' });
    }
  });
}

function terminal(t, st) {
  const box = el('div', { class: 'term ' + (t.tema || '') });
  const body = el('div', { class: 'body' });
  box.append(el('div', { class: 'bar' }, el('i'), el('i'), el('i'), el('span', { text: ' ' + t.titulo })), body);
  const show = async secret => {
    const label = `term|${current.cn}|${t.id}`;
    const name = 'data/t-' + (await sha(`${SALT}|${label}|${secret}`)).slice(0, 24) + '.txt';
    const data = await openBundle(name, secret, label);
    body.replaceChildren(el('h3', { text: t.titulo }), renderBlocks(data.conteudo));
    box.classList.add('open');
  };
  const form = el('form', { autocomplete: 'off' },
    el('h3', { text: t.titulo }), el('p', { text: t.descricao }),
    t.campos.map((c, i) => el('input', { id: `f-${t.id}-${i}`, placeholder: c, 'aria-label': c, type: /senha/i.test(c) ? 'password' : 'text', spellcheck: 'false' })),
    el('button', { type: 'submit' }, t.tipo === 'palavra' ? 'Girar a fechadura' : 'Entrar'),
    el('p', { class: 'err', role: 'status' }));
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    const secret = t.campos.map((c, i) => norm($(`f-${t.id}-${i}`).value)).join('|');
    const err = form.querySelector('.err');
    err.textContent = 'Verificando…';
    try {
      await show(secret);
      const s3 = caseState(); s3.terms = s3.terms || {}; s3.terms[t.id] = secret; store.set('case:' + current.cn, s3);
    } catch { err.textContent = t.tipo === 'palavra' ? 'Clique seco. A fechadura não cedeu.' : 'Usuário ou senha inválidos.'; }
  });
  body.append(form);
  if (st.terms[t.id]) show(st.terms[t.id]).catch(() => {});
  return box;
}

async function showSolution() {
  const { cn } = current;
  const name = 'data/s-' + (await sha(`${SALT}|sol|${cn}`)).slice(0, 24) + '.txt';
  const data = await openBundle(name, cn, 'sol');
  for (const id of current.c.fases) if (data.fases?.[id]) await loadPhase(id, data.fases[id]).catch(() => {});
  $('sol').replaceChildren(el('div', { class: 'solution' }, el('h2', { text: 'Solução' }), renderBlocks(data.solucao)));
  $('giveup').hidden = true;
}

// ---------- diálogo de desistência
$('dlg-cancel').addEventListener('click', () => { $('dlg').hidden = true; });
$('dlg-ok').addEventListener('click', () => {
  if (norm($('dlg-input').value) !== 'desisto') { $('dlg-input').focus(); return; }
  $('dlg').hidden = true;
  const st = caseState();
  st.gaveUp = true; store.set('case:' + current.cn, st);
  showSolution();
});
document.addEventListener('keydown', e => { if (e.key === 'Escape') $('dlg').hidden = true; });

// ---------- página inicial e rotas
function home() {
  current = null; $('case').hidden = true; $('home').hidden = false; document.title = 'Arquivo Central de Casos';
  const rec = store.get('recent', []);
  $('recent-wrap').hidden = !rec.length;
  $('recent').replaceChildren(...rec.map(r => el('li', {}, el('a', { href: '#' + slug(r.codigo), text: `${r.codigo} · ${r.titulo}` }))));
}
$('code-form').addEventListener('submit', async e => {
  e.preventDefault();
  $('code-msg').textContent = 'Procurando no arquivo…';
  if (await openCase($('code').value)) $('code-msg').textContent = '';
});
$('home-link').addEventListener('click', e => { e.preventDefault(); history.replaceState(null, '', location.pathname + location.search); home(); });
async function route() {
  const h = location.hash.slice(1);
  if (h && (!current || slug(current.c.codigo) !== h)) { if (!(await openCase(h, { quiet: true }))) home(); }
  else if (!h) home();
}
addEventListener('hashchange', route);
route();
}
