const $ = (s) => document.querySelector(s);
function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) e.append(k); // append() con texto: no interpreta HTML
  return e;
}
async function api(url, method = 'GET', body) {
  const r = await fetch(url, { method, credentials: 'same-origin', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  if (r.status === 401) { location = '/login?next=/admin'; throw new Error('Sesión expirada'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Error');
  return d;
}
const fdate = (d) => new Date(d).toLocaleString('es-CL', { dateStyle: 'short', timeStyle: 'short' });

function showResult(d, title) {
  $('#result').replaceChildren(h('div', { class: 'panel' },
    h('h3', {}, title),
    h('img', { src: d.qr, alt: 'Código QR del brazalete', width: '220', height: '220' }),
    h('p', { class: 'url' }, d.url),
    h('a', { class: 'btn', href: d.qr, download: 'qr-paciente-' + d.id + '.png' }, 'Descargar QR'),
    h('p', { class: 'warn' }, 'Este código se muestra una sola vez. Descárgalo o imprímelo ahora: no se guarda en el servidor.')));
  window.scrollTo(0, 0);
}

async function loadPatients() {
  const rows = await api('/api/patients');
  $('#plist').replaceChildren(...rows.map((p) => h('tr', {},
    h('td', {}, p.nombre), h('td', {}, String(p.edad ?? '')), h('td', {}, p.sangre || ''), h('td', {}, String(p.activos)),
    h('td', {}, h('div', { class: 'row' },
      h('button', { onclick: async () => { if (confirm('Se invalidará el brazalete actual y se creará uno nuevo. ¿Continuar?')) { showResult(await api(`/api/patients/${p.id}/regenerate`, 'POST'), 'Brazalete nuevo para ' + p.nombre); loadPatients(); } } }, 'Regenerar'),
      h('button', { class: 'dng', onclick: async () => { if (confirm('El QR dejará de funcionar. ¿Revocar?')) { await api(`/api/patients/${p.id}/revoke`, 'POST'); loadPatients(); } } }, 'Revocar'),
      h('button', { class: 'dng', onclick: async () => { if (confirm('Se borrará la ficha completa. ¿Eliminar?')) { await api(`/api/patients/${p.id}`, 'DELETE'); loadPatients(); } } }, 'Eliminar')))
  )));
}
async function loadAudit() {
  const rows = await api('/api/audit');
  $('#alist').replaceChildren(...rows.map((l) => h('tr', {}, h('td', {}, fdate(l.at)), h('td', {}, l.tipo), h('td', {}, l.nombre || '—'), h('td', {}, l.email || '—'), h('td', {}, l.ip || ''))));
}

$('#f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const ids = ['nombre', 'edad', 'sangre', 'rut', 'alergias', 'condiciones', 'medicamentos', 'medico', 'contacto_nombre', 'contacto_tel', 'notas'];
  const body = Object.fromEntries(ids.map((i) => [i, $('#' + i).value]));
  const m = $('#fmsg'); m.textContent = ''; m.className = '';
  try {
    showResult(await api('/api/patients', 'POST', body), 'Brazalete creado para ' + body.nombre);
    e.target.reset(); loadPatients();
  } catch (err) { m.className = 'err'; m.textContent = err.message; }
});
$('#out').addEventListener('click', async () => { await api('/api/logout', 'POST'); location = '/login'; });

(async () => {
  const me = await api('/api/me');
  if (me.role !== 'admin') { document.body.textContent = 'Tu cuenta no tiene permisos de administrador.'; return; }
  loadPatients(); loadAudit();
})();
