// Crea el primer administrador y un paciente de ejemplo. Uso: npm run seed
require('dotenv').config();
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { Pool } = require('pg');
const { DATABASE_URL, ADMIN_EMAIL, ADMIN_PASSWORD, PUBLIC_URL = 'http://localhost:3000' } = process.env;

(async () => {
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 10) throw new Error('Define ADMIN_EMAIL y ADMIN_PASSWORD (mínimo 10 caracteres) en .env');
  const db = new Pool({ connectionString: DATABASE_URL });
  await db.query(`INSERT INTO users(email,password_hash,role) VALUES($1,$2,'admin') ON CONFLICT (email) DO NOTHING`,
    [ADMIN_EMAIL.toLowerCase(), await bcrypt.hash(ADMIN_PASSWORD, 12)]);
  const p = await db.query(`INSERT INTO patients(nombre,edad,sangre,alergias,condiciones,medicamentos,contacto_nombre,contacto_tel,rut,medico,notas)
    VALUES('María González (ejemplo)',58,'A+','{Penicilina,Látex}','{Diabetes tipo 2,Hipertensión}','{Metformina 850 mg,Losartán 50 mg}','Pedro González','+56912345678','11.111.111-1','Dra. Rojas','Paciente ficticio de prueba.') RETURNING id`);
  const token = crypto.randomBytes(18).toString('base64url');
  await db.query('INSERT INTO bracelets(patient_id,token_hash) VALUES($1,$2)', [p.rows[0].id, crypto.createHash('sha256').update(token).digest('hex')]);
  console.log('Administrador listo:', ADMIN_EMAIL);
  console.log('Ficha de ejemplo:', `${PUBLIC_URL}/p/${token}`);
  await db.end();
})().catch((e) => { console.error(e.message); process.exit(1); });
