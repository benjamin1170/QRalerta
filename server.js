require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const QRCode = require('qrcode');
const path = require('path');
const { Pool } = require('pg');

const { DATABASE_URL, JWT_SECRET, PUBLIC_URL = 'http://localhost:3000', PORT = 3000 } = process.env;
if (!DATABASE_URL || !JWT_SECRET || JWT_SECRET.length < 24) {
  console.error('Faltan variables en .env (DATABASE_URL y un JWT_SECRET de al menos 24 caracteres).');
  process.exit(1);
}

const db = new Pool({ connectionString: DATABASE_URL });
const app = express();
const LOCKOUT_ATTEMPTS = 5;
const LOCKOUT_MINUTES = 15;

app.set('trust proxy', 1); // necesario detrás de Render/Railway/nginx para ver la IP real
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: '50kb' }));
app.use(cookieParser());
app.use('/static', express.static(path.join(__dirname, 'public'), { index: false }));

/* ---------- utilidades ---------- */
const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');
const newToken = () => crypto.randomBytes(18).toString('base64url'); // 144 bits
const TOKEN_RE = /^[A-Za-z0-9_-]{20,40}$/;
const BLOOD = ['O+', 'O-', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'Desconocido'];
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const str = (s, max = 200) => (typeof s === 'string' ? s.trim().slice(0, max) : '');
const list = (a) => (Array.isArray(a) ? a : String(a || '').split(','))
  .map((x) => str(x, 120)).filter(Boolean).slice(0, 20);
const secure = PUBLIC_URL.startsWith('https');

const sign = (u) => jwt.sign({ id: u.id, role: u.role }, JWT_SECRET, { expiresIn: '8h' });
const loadUser = async (userId) => {
  const r = await db.query('SELECT id, email, role FROM users WHERE id=$1', [userId]);
  const u = r.rows[0];
  if (!u || !['admin', 'salud'].includes(u.role)) return null;
  return { id: u.id, email: u.email, role: u.role };
};
const maybeUser = async (req) => {
  try {
    const token = req.cookies && req.cookies.sid;
    if (!token) return null;
    const payload = jwt.verify(token, JWT_SECRET);
    if (!payload || !payload.id) return null;
    return await loadUser(payload.id);
  } catch (e) {
    return null;
  }
};
const auth = (roles) => async (req, res, next) => {
  const u = await maybeUser(req);
  if (!u) return res.status(401).json({ error: 'Debes iniciar sesión' });
  if (roles && !roles.includes(u.role)) return res.status(403).json({ error: 'No tienes permiso' });
  req.user = u; next();
};
const audit = (tipo, o = {}) => db.query(
  'INSERT INTO access_log(tipo,patient_id,bracelet_id,user_id,ip) VALUES($1,$2,$3,$4,$5)',
  [tipo, o.patient_id || null, o.bracelet_id || null, o.user_id || null, o.ip || null]
).catch((e) => console.error('audit:', e.message));

async function issueBracelet(patientId) {
  const token = newToken();
  const r = await db.query('INSERT INTO bracelets(patient_id,token_hash) VALUES($1,$2) RETURNING id', [patientId, sha(token)]);
  const url = `${PUBLIC_URL}/p/${token}`;
  const qr = await QRCode.toDataURL(url, { errorCorrectionLevel: 'M', margin: 2, width: 400 });
  return { id: patientId, bracelet_id: r.rows[0].id, url, qr }; // el token solo existe aquí, no se guarda
}

/* ---------- límites de uso ---------- */
const scanLimit = rateLimit({ windowMs: 60_000, limit: 30, standardHeaders: true, legacyHeaders: false });
const loginLimit = rateLimit({ windowMs: 15 * 60_000, limit: 10, standardHeaders: true, legacyHeaders: false });

/* ---------- sesión ---------- */
const DUMMY = bcrypt.hashSync('relleno-para-igualar-tiempos', 10);
app.post('/api/login', loginLimit, async (req, res) => {
  const email = str(req.body.email, 200).toLowerCase();
  const pass = str(req.body.password, 200);
  const ip = req.ip;
  const r = await db.query('SELECT * FROM users WHERE email=$1', [email]);
  const u = r.rows[0];

  if (u && u.locked_until && new Date(u.locked_until).getTime() > Date.now()) {
    return res.status(403).json({ error: 'Cuenta bloqueada temporalmente por varios intentos fallidos' });
  }
  if (u && u.locked_until && new Date(u.locked_until).getTime() <= Date.now()) {
    await db.query('UPDATE users SET failed_login_attempts=0, locked_until=NULL WHERE id=$1', [u.id]);
    u.failed_login_attempts = 0;
    u.locked_until = null;
  }

  const ok = await bcrypt.compare(pass, u ? u.password_hash : DUMMY);
  if (!u || !ok) {
    if (u) {
      const attempts = Number(u.failed_login_attempts || 0) + 1;
      const lockedUntil = attempts >= LOCKOUT_ATTEMPTS ? new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000) : null;
      await db.query(
        'UPDATE users SET failed_login_attempts=$1, locked_until=$2 WHERE id=$3',
        [attempts, lockedUntil, u.id]
      );
      audit('login_fallido', { user_id: u.id, ip });
      if (attempts >= LOCKOUT_ATTEMPTS) {
        return res.status(403).json({ error: `Cuenta bloqueada por ${LOCKOUT_MINUTES} minutos por demasiados intentos fallidos` });
      }
    }
    return res.status(401).json({ error: 'Correo o contraseña incorrectos' });
  }

  await db.query('UPDATE users SET failed_login_attempts=0, locked_until=NULL WHERE id=$1', [u.id]);
  audit('login_exitoso', { user_id: u.id, ip });
  res.cookie('sid', sign(u), { httpOnly: true, sameSite: 'strict', secure, maxAge: 8 * 3600 * 1000 });
  res.json({ role: u.role });
});
app.post('/api/logout', (req, res) => { res.clearCookie('sid'); res.json({ ok: true }); });
app.get('/api/me', auth(), (req, res) => res.json(req.user));

/* ---------- ficha pública (lo que ve quien escanea) ---------- */
const chips = (a, c = '') => (a && a.length ? a : ['Sin datos']).map((x) => `<span class="chip ${c}">${esc(x)}</span>`).join('');
const page = (title, body) => `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title><link rel="stylesheet" href="/static/style.css"></head><body><main class="wrap">${body}</main></body></html>`;

app.get('/p/:token', scanLimit, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const token = req.params.token, ip = req.ip;
  let row = null;
  if (TOKEN_RE.test(token)) {
    const r = await db.query('SELECT b.id AS bid, b.active, p.* FROM bracelets b JOIN patients p ON p.id=b.patient_id WHERE b.token_hash=$1', [sha(token)]);
    row = r.rows[0];
  }
  if (!row || !row.active) {
    audit('invalido', { ip });
    return res.status(404).send(page('Brazalete no válido', '<div class="card"><h1>Este brazalete no es válido</h1><p>El código fue revocado o no existe. Si necesitas ayuda médica, llama al <a href="tel:131">131</a>.</p></div>'));
  }
  const user = await maybeUser(req);
  const pro = user && ['admin', 'salud'].includes(user.role);
  audit(pro ? 'profesional' : 'emergencia', { patient_id: row.id, bracelet_id: row.bid, user_id: pro ? user.id : null, ip });
  const tel = /^\+?[0-9]{6,15}$/.test(row.contacto_tel || '') ? row.contacto_tel : null;
  let h = `<div class="band"><small>Información de emergencia</small><div class="blood"><span>Sangre</span><b>${esc(row.sangre || '?')}</b></div></div><div class="card">
    <p class="name">${esc(row.nombre)}</p><p class="muted">${row.edad != null ? esc(row.edad) + ' años' : ''}</p>
    <div class="sec"><h3>Alergias</h3>${chips(row.alergias, 'r')}</div>
    <div class="sec"><h3>Condiciones médicas</h3>${chips(row.condiciones)}</div>
    <div class="sec"><h3>Medicamentos</h3>${chips(row.medicamentos)}</div>
    <div class="sec"><h3>Contacto de emergencia</h3><p><b>${esc(row.contacto_nombre || 'Sin datos')}</b></p>
    ${tel ? `<a class="btn pri" href="tel:${tel}">Llamar ${esc(tel)}</a> ` : ''}<a class="btn dng" href="tel:131">Llamar al 131</a></div>`;
  if (pro) {
    h += `<div class="sec pro"><h3>Ficha completa (personal de salud)</h3><p><b>RUT:</b> ${esc(row.rut || '—')}<br><b>Médico tratante:</b> ${esc(row.medico || '—')}</p><p><b>Notas clínicas:</b><br>${esc(row.notas || 'Sin notas')}</p></div>`;
  } else {
    h += `<div class="sec"><a class="btn" href="/login?next=${encodeURIComponent('/p/' + token)}">Soy personal de salud</a></div>`;
  }
  res.send(page(row.nombre, h + '</div><p class="muted sm">Este acceso quedó registrado.</p>'));
});

/* ---------- páginas estáticas ---------- */
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('/', (req, res) => res.redirect('/login'));

/* ---------- API de administración ---------- */
const admin = auth(['admin']);
function readPatient(b) {
  const edad = parseInt(b.edad, 10);
  const sangre = BLOOD.includes(b.sangre) ? b.sangre : 'Desconocido';
  const nombre = str(b.nombre, 150);
  if (!nombre) return { error: 'El nombre es obligatorio' };
  if (!(edad >= 0 && edad <= 120)) return { error: 'La edad debe estar entre 0 y 120' };
  return { v: [nombre, edad, sangre, list(b.alergias), list(b.condiciones), list(b.medicamentos),
    str(b.contacto_nombre, 150), str(b.contacto_tel, 20), str(b.rut, 20), str(b.medico, 150), str(b.notas, 2000)] };
}

app.get('/api/patients', admin, async (req, res) => {
  const r = await db.query(`SELECT p.id,p.nombre,p.edad,p.sangre,
    (SELECT count(*) FROM bracelets b WHERE b.patient_id=p.id AND b.active)::int AS activos
    FROM patients p ORDER BY p.id DESC LIMIT 500`);
  res.json(r.rows);
});

app.post('/api/patients', admin, async (req, res) => {
  const p = readPatient(req.body);
  if (p.error) return res.status(400).json({ error: p.error });
  const r = await db.query(`INSERT INTO patients(nombre,edad,sangre,alergias,condiciones,medicamentos,contacto_nombre,contacto_tel,rut,medico,notas)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, p.v);
  res.status(201).json(await issueBracelet(r.rows[0].id));
});

// Regenerar = invalida los brazaletes anteriores y emite uno nuevo (por pérdida o robo)
app.post('/api/patients/:id/regenerate', admin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const ex = await db.query('SELECT 1 FROM patients WHERE id=$1', [id]);
  if (!ex.rowCount) return res.status(404).json({ error: 'Paciente no encontrado' });
  await db.query('UPDATE bracelets SET active=false WHERE patient_id=$1', [id]);
  res.json(await issueBracelet(id));
});

app.post('/api/patients/:id/revoke', admin, async (req, res) => {
  await db.query('UPDATE bracelets SET active=false WHERE patient_id=$1', [parseInt(req.params.id, 10)]);
  res.json({ ok: true });
});

app.delete('/api/patients/:id', admin, async (req, res) => {
  await db.query('DELETE FROM patients WHERE id=$1', [parseInt(req.params.id, 10)]);
  res.json({ ok: true });
});

app.get('/api/audit', admin, async (req, res) => {
  const r = await db.query(`SELECT l.at,l.tipo,l.ip,p.nombre,u.email FROM access_log l
    LEFT JOIN patients p ON p.id=l.patient_id LEFT JOIN users u ON u.id=l.user_id
    ORDER BY l.at DESC LIMIT 200`);
  res.json(r.rows);
});

app.post('/api/users', admin, async (req, res) => {
  const email = str(req.body.email, 200).toLowerCase(), pass = str(req.body.password, 200);
  if (req.body.role === 'admin') return res.status(400).json({ error: 'Solo se pueden crear cuentas de salud desde esta API' });
  const role = 'salud';
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: 'Correo no válido' });
  if (pass.length < 10) return res.status(400).json({ error: 'La contraseña debe tener al menos 10 caracteres' });
  try {
    await db.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3)', [email, await bcrypt.hash(pass, 12), role]);
    res.status(201).json({ ok: true });
  } catch (e) { res.status(409).json({ error: 'Ese correo ya existe' }); }
});

/* ---------- errores ---------- */
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Error interno' }); });
process.on('unhandledRejection', (e) => console.error('unhandledRejection:', e));
app.listen(PORT, () => console.log(`PulseTag escuchando en ${PUBLIC_URL} (puerto ${PORT})`));
