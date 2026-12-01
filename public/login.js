document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const msg = document.getElementById('msg');
  msg.textContent = '';
  try {
    const r = await fetch('/api/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'same-origin',
      body: JSON.stringify({ email: document.getElementById('email').value, password: document.getElementById('password').value })
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || 'No se pudo ingresar');
    const next = new URLSearchParams(location.search).get('next');
    // solo rutas internas, para evitar redirecciones a otros sitios
    location = next && next.startsWith('/') && !next.startsWith('//') ? next : (d.role === 'admin' ? '/admin' : '/login');
  } catch (err) {
    msg.className = 'err'; msg.textContent = err.message;
  }
});
