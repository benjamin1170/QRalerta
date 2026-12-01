-- Ejecutar una vez:  psql "$DATABASE_URL" -f schema.sql
CREATE TABLE IF NOT EXISTS users (
  id                   SERIAL PRIMARY KEY,
  email                TEXT UNIQUE NOT NULL,
  password_hash        TEXT NOT NULL,
  role                 TEXT NOT NULL CHECK (role IN ('admin','salud')),
  failed_login_attempts INT NOT NULL DEFAULT 0,
  locked_until          TIMESTAMPTZ,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS patients (
  id              SERIAL PRIMARY KEY,
  nombre          TEXT NOT NULL,
  edad            INT CHECK (edad BETWEEN 0 AND 120),
  sangre          TEXT,
  alergias        TEXT[] NOT NULL DEFAULT '{}',
  condiciones     TEXT[] NOT NULL DEFAULT '{}',
  medicamentos    TEXT[] NOT NULL DEFAULT '{}',
  contacto_nombre TEXT,
  contacto_tel    TEXT,
  rut             TEXT,
  medico          TEXT,
  notas           TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Del token solo se guarda su hash (SHA-256): si se filtra la base, los QR siguen siendo inútiles.
CREATE TABLE IF NOT EXISTS bracelets (
  id         SERIAL PRIMARY KEY,
  patient_id INT NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  token_hash TEXT UNIQUE NOT NULL,
  active     BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS access_log (
  id         BIGSERIAL PRIMARY KEY,
  at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  tipo       TEXT NOT NULL,            -- emergencia | profesional | invalido
  patient_id INT REFERENCES patients(id) ON DELETE SET NULL,
  bracelet_id INT,
  user_id    INT REFERENCES users(id) ON DELETE SET NULL,
  ip         TEXT
);
CREATE INDEX IF NOT EXISTS idx_log_at ON access_log(at DESC);
CREATE INDEX IF NOT EXISTS idx_bracelets_patient ON bracelets(patient_id);
