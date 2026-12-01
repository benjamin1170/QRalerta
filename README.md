# PulseTag · brazalete médico con QR (backend real)

Node.js + Express + PostgreSQL. Al escanear el QR del brazalete se abre una ficha de emergencia; el personal de salud inicia sesión para ver la ficha completa. Todo acceso queda en un registro.

## Puesta en marcha

Necesitas Node.js 20+ y PostgreSQL.

```bash
createdb pulsetag
psql "postgres://postgres:postgres@localhost:5432/pulsetag" -f schema.sql
npm install
cp .env.example .env        # edita JWT_SECRET, ADMIN_EMAIL y ADMIN_PASSWORD
npm run seed                # crea el admin y una ficha de ejemplo (te imprime su URL)
npm start
```

Luego entra a http://localhost:3000/login con el admin del `.env`, y desde `/admin` crea pacientes y QR.

## Cómo está armado

| Ruta | Quién | Qué hace |
|---|---|---|
| `GET /p/:token` | cualquiera | Ficha de emergencia. Si hay sesión de salud/admin, muestra además RUT, médico y notas |
| `POST /api/login`, `/api/logout` | cualquiera | Sesión por cookie `httpOnly` (8 h) |
| `GET/POST /api/patients` | admin | Listar / crear paciente + QR |
| `POST /api/patients/:id/regenerate` | admin | Invalida brazaletes y emite uno nuevo |
| `POST /api/patients/:id/revoke` | admin | Deja el QR sin efecto |
| `DELETE /api/patients/:id` | admin | Borra la ficha |
| `GET /api/audit` | admin | Últimos 200 accesos |
| `POST /api/users` | admin | Crea cuentas de personal de salud (`role: "salud"`) |

Para crear una cuenta de salud, con sesión de admin iniciada, por ejemplo desde la consola del navegador en `/admin`:

```js
fetch('/api/users',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:'enfermera@ejemplo.cl',password:'una-clave-larga-123',role:'salud'})}).then(r=>r.json()).then(console.log)
```

## Decisiones de seguridad (y por qué)

- **El QR solo contiene una URL con un token aleatorio de 144 bits.** No lleva datos médicos.
- **En la base solo se guarda el hash SHA-256 del token.** Si alguien filtra la base de datos, no puede reconstruir los QR. Por eso el QR se muestra una sola vez al crearlo o regenerarlo.
- **Revocar y regenerar** cubre el caso de brazalete perdido.
- Contraseñas con bcrypt (costo 12); el login compara siempre contra un hash para no revelar si el correo existe.
- Límite de 30 escaneos/min por IP en `/p/*` y 10 intentos de login cada 15 min.
- Todas las consultas SQL son parametrizadas; la salida HTML se escapa; Helmet aplica una CSP estricta (por eso no hay scripts ni estilos inline).
- Cookie `httpOnly` + `sameSite=strict` (y `secure` automático si `PUBLIC_URL` es https).
- Registro de auditoría de cada escaneo, acceso profesional y código inválido.

## Antes de usarlo con datos reales

Esto es un prototipo sólido, pero no un sistema clínico listo para producción. Faltaría:

1. **HTTPS obligatorio** (Render, Railway, Fly.io o nginx + Let's Encrypt) y `PUBLIC_URL` con https.
2. **Cifrado de la base en reposo** y respaldos (la mayoría de los hosting gestionados lo ofrecen).
3. **Consentimiento informado** del paciente y política de privacidad (Ley 19.628, Ley 21.719 y Ley 20.584 en Chile). Los datos de salud son datos sensibles.
4. Doble factor (2FA) para cuentas de salud y bloqueo de cuentas tras intentos fallidos.
5. Un proceso para revisar el registro de accesos y para que el paciente pida ver, corregir o borrar sus datos.
6. Pruebas automatizadas y una revisión de seguridad externa.

## Ideas para seguir

- Pantalla de gestión de usuarios en el panel.
- Editar fichas (hoy solo se crean, se revocan y se eliminan).
- Exportar el registro de accesos a CSV.
- Impresión de la etiqueta del brazalete con el QR y el nombre.
- Tests con Jest + Supertest.
