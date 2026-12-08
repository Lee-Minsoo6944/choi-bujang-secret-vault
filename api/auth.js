export default async function handler(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'POST') { response.status(405).json({ error: 'METHOD_NOT_ALLOWED' }); return; }
  const raw = request.body;
  let data = raw;
  if (typeof raw === 'string') { try { data = JSON.parse(raw); } catch { data = null; } }
  if (!data || typeof data.email !== 'string' || typeof data.password !== 'string'
      || data.email.length > 254 || data.password.length > 200
      || !['login', 'signup'].includes(data.action)) {
    response.status(400).json({ error: 'INVALID_REQUEST' });
    return;
  }
  const key = process.env.SUPABASE_SECRET_KEY;
  const base = process.env.SUPABASE_URL;
  if (!key || !base) { response.status(500).json({ error: 'SERVER_NOT_CONFIGURED' }); return; }
  const path = data.action === 'login' ? 'token?grant_type=password' : 'signup';
  try {
    const upstream = await fetch(base + '/auth/v1/' + path, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: data.email, password: data.password }),
    });
    const out = await upstream.json().catch(() => ({}));
    if (!upstream.ok) {
      response.status(upstream.status >= 500 ? 502 : 400).json({ error: out.msg || out.error_description || out.message || 'REQUEST_REJECTED' });
      return;
    }
    response.status(200).json({ access_token: out.access_token ?? null });
  } catch {
    response.status(502).json({ error: 'UPSTREAM_FAILED' });
  }
}
