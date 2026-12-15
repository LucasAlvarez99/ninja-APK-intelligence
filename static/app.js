const $ = id => document.getElementById(id);
const form = $('scanForm'), progress = $('progress');
let activeJob = null, poller = null, report = null, tab = 'resumen';
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const mb = n => (n / 1048576).toFixed(1) + ' MB';
const store = {get: k => { try { return localStorage.getItem(k); } catch { return null; } },
               set: (k, v) => { try { localStorage.setItem(k, v); } catch {} }};

$('apkFile').addEventListener('change', e => {
  const f = e.target.files[0];
  if (f) $('fileInfo').textContent = `${f.name} · ${mb(f.size)}`;
});

function busy(on) { $('startBtn').disabled = on; $('cancelBtn').classList.toggle('hidden', !on); }

form.addEventListener('submit', async e => {
  e.preventDefault();
  busy(true); progress.classList.remove('hidden'); progress.textContent = 'Subiendo APK...';
  try {
    const r = await fetch('/api/analyze', {method: 'POST', body: new FormData(form)});
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw Error(d.error || `Error del servidor (${r.status})`);
    follow(d.job_id);
  } catch (err) { progress.textContent = err.message; busy(false); }
});

$('cancelBtn').addEventListener('click', async () => {
  if (activeJob) await fetch('/api/cancel/' + activeJob, {method: 'POST'});
  progress.textContent = 'Cancelando...';
});

function follow(id) {
  activeJob = id; store.set('lastJob', id);
  clearInterval(poller);
  poller = setInterval(check, 1500); check();
}

async function check() {
  try {
    const r = await fetch('/api/status/' + activeJob), d = await r.json();
    if (r.status === 404) { stop(); progress.textContent = d.error; return; }
    progress.classList.remove('hidden');
    progress.textContent = `${d.apk_name ? d.apk_name + ' (' + mb(d.apk_size) + ') · ' : ''}${d.stage || d.status}`;
    if (d.status === 'queued' || d.status === 'running') { busy(true); return; }
    stop();
    if (d.status === 'done') await loadResult(d);
    else if (d.status === 'error') progress.textContent = d.error;
    else if (d.status === 'cancelled') progress.textContent = 'Análisis cancelado.';
  } catch { progress.textContent = 'No se pudo consultar el estado.'; }
}
function stop() { clearInterval(poller); busy(false); }

async function loadResult(job) {
  const r = await fetch('/api/result/' + activeJob);
  report = await r.json();
  $('download').href = '/api/report/' + activeJob;
  $('resultTitle').textContent = '2. Resultados · ' + (job.apk_name || report.apk_name);
  $('results').classList.remove('hidden'); $('assistant').classList.remove('hidden');
  renderTabs();
}

const TABS = [['resumen','Resumen'],['reglas','Reglas'],['permisos','Permisos'],['componentes','Componentes'],['hallazgos','Hallazgos'],['urls','URLs y SDKs']];
function renderTabs() {
  $('tabs').innerHTML = TABS.map(([k, n]) => `<button class="${k === tab ? 'on' : ''}" data-t="${k}">${n}</button>`).join('');
  $('tabs').querySelectorAll('button').forEach(b => b.onclick = () => { tab = b.dataset.t; renderTabs(); });
  ({resumen, reglas, permisos, componentes, hallazgos, urls})[tab]();
}
const body = html => $('tabBody').innerHTML = html;
const kv = rows => `<div class="kv">${rows.map(([k, v]) => `<b>${esc(k)}</b><span>${v}</span>`).join('')}</div>`;

function resumen() {
  const a = report.app || {}, s = a.signing || {};
  const notes = (report.notes || []).map(n => `<div>• ${esc(n)}</div>`).join('');
  const sevCount = ['alta','media','baja'].map(x => `<span class="badge sev-${x}">${report.rules.filter(r => r.severity === x).length} ${x}</span>`).join('');
  body(`<div class="stats">
      <div class="stat"><b>${report.files_scanned}</b><span>Archivos analizados</span></div>
      <div class="stat"><b>${report.finding_groups}</b><span>Grupos con coincidencias</span></div>
      <div class="stat"><b>${(report.tools || []).join(' + ') || '—'}</b><span>Herramientas usadas</span></div></div>
    ${a.package ? kv([
      ['Paquete', esc(a.package)], ['Versión', `${esc(a.version_name)} (${esc(a.version_code)})`],
      ['SDK mínimo / objetivo', `${a.min_sdk} / ${a.target_sdk}`],
      ['Firma', `v1 ${s.v1 ? '✔' : '✘'} · v2 ${s.v2 ? '✔' : '✘'} · v3 ${s.v3 ? '✔' : '✘'}`],
      ['Certificado', esc((s.certificates?.[0]?.subject || '—')) + (s.certificates?.[0]?.not_after ? ' · vence ' + esc(s.certificates[0].not_after) : '')],
      ['Código', `${a.dex_files} DEX · ${a.class_count} clases · ofuscación estimada ${Math.round((a.obfuscation_ratio || 0) * 100)}%`],
      ['Reglas', sevCount || 'sin alertas'], ['Secretos (redactados)', report.secrets_found],
    ]) : ''}
    <p class="muted">${esc(report.status_message)} ${esc(report.scope_note)}</p>
    ${notes ? `<div class="notes"><b>Límites y avisos</b>${notes}</div>` : ''}`);
}

function reglas() {
  body((report.rules || []).map(r => `<div class="finding"><h4><span class="badge sev-${r.severity}">${esc(r.severity)}</span>${esc(r.id)} · ${esc(r.title)}</h4>
    <div>${esc(r.detail)}</div><div class="why">Por qué importa: ${esc(r.why)} · Confianza: ${esc(r.confidence)}</div>
    ${(r.evidence || []).map(x => `<code>${esc(x)}</code>`).join('')}</div>`).join('') || '<p class="muted">Sin reglas disparadas (o no se pudo leer el manifiesto).</p>');
}

function permisos() {
  const p = report.app?.permissions || [];
  body(p.length ? p.map(x => `<span class="chip ${x.dangerous ? 'warn' : ''}">${esc(x.name.replace('android.permission.', ''))}</span>`).join('') : '<p class="muted">No solicita permisos.</p>');
}

function componentes() {
  const c = report.app?.components || [];
  body(c.map(x => `<div class="finding"><span class="badge ${x.exported ? 'sev-media' : 'sev-info'}">${x.exported ? 'expuesto' : 'interno'}</span>${esc(x.kind)} · ${esc(x.name)}
    ${x.permission ? `<div class="why">Protegido por ${esc(x.permission)}</div>` : ''}</div>`).join('') || '<p class="muted">Sin componentes.</p>');
}

function hallazgos() {
  const cats = Object.keys(report.category_counts || {});
  body(`<div class="filters"><select id="fcat"><option value="">Todas las categorías</option>${cats.map(c => `<option>${esc(c)}</option>`).join('')}</select>
    <input id="ftxt" placeholder="Filtrar por archivo o texto..."></div><div id="flist"></div>`);
  const draw = () => {
    const c = $('fcat').value, t = $('ftxt').value.toLowerCase();
    const list = report.findings.filter(f => (!c || f.category === c) &&
      (!t || f.file.toLowerCase().includes(t) || f.excerpts.some(x => x.text.toLowerCase().includes(t))));
    $('flist').innerHTML = (list.slice(0, 150).map(f => `<div class="finding"><h4>${esc(f.id)} · ${esc(f.category)} · ${esc(f.file)}</h4>
      <div class="muted">Términos: ${esc(f.terms.join(', '))}${f.kind === 'strings' ? ' · strings del binario' : ''}</div>
      ${f.excerpts.map(x => `<code>L${x.line}: ${esc(x.text)}</code>`).join('')}</div>`).join('') || '<p class="muted">Sin coincidencias.</p>')
      + (list.length > 150 ? `<p class="muted">Mostrando 150 de ${list.length}. Usá el filtro.</p>` : '');
  };
  $('fcat').onchange = draw; $('ftxt').oninput = draw; draw();
}

function urls() {
  const sdks = (report.app?.sdks || []).map(s => `<span class="chip">${esc(s.name)} · ${esc(s.type)}</span>`).join('');
  body(`<h4>SDKs detectados</h4>${sdks || '<p class="muted">Ninguno de la lista conocida.</p>'}<h4>Dominios referenciados</h4>` +
    (report.urls.map(u => `<div class="finding"><span class="badge ${u.cleartext ? 'sev-baja' : 'sev-info'}">${u.cleartext ? 'http' : 'https'}</span>${esc(u.id)} · ${esc(u.host)} (${u.count})
      <code>${esc(u.sample)}</code></div>`).join('') || '<p class="muted">Sin URLs.</p>'));
}

// ── IA local ──
async function loadOllama() {
  const s = $('ollamaState'), sel = $('model');
  try {
    const r = await fetch('/api/ollama'), d = await r.json();
    if (!d.ok) { s.textContent = 'Ollama no responde en ' + d.host + '. Abrilo y recargá la página.'; return; }
    sel.innerHTML = d.models.map(m => `<option ${m === d.default ? 'selected' : ''}>${esc(m)}</option>`).join('');
    s.textContent = d.models.length ? d.models.length + ' modelo(s) instalado(s)' : 'Ollama activo, pero sin modelos: ejecutá "ollama pull ' + d.default + '"';
  } catch { s.textContent = 'No se pudo consultar Ollama.'; }
}
loadOllama();
$('askBtn').addEventListener('click', async e => {
  const btn = e.currentTarget, q = $('question').value.trim();
  if (!q) return;
  const a = $('answer'); btn.disabled = true;
  a.textContent = 'Consultando IA local... (con modelos grandes en CPU puede tardar un par de minutos)';
  try {
    const r = await fetch('/api/ask/' + activeJob, {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({question: q, model: $('model').value})});
    const d = await r.json(); a.textContent = d.answer || d.error;
  } catch { a.textContent = 'No se pudo conectar con la IA.'; }
  finally { btn.disabled = false; }
});

// Recuperar el último análisis al recargar la página
const last = store.get('lastJob');
if (last) { activeJob = last; fetch('/api/status/' + last).then(r => r.ok ? r.json() : null).then(d => {
  if (!d) return;
  if (d.status === 'done') { progress.classList.remove('hidden'); progress.textContent = (d.apk_name || '') + ' · resultado anterior'; loadResult(d); }
  else if (d.status === 'queued' || d.status === 'running') follow(last);
}); }
