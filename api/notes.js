export default async function handler(_request, response) {
  response.setHeader('Cache-Control', 'no-store');
  const base = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;
  if (!base || !key) {
    response.status(500).json({ error: 'SERVER_NOT_CONFIGURED' });
    return;
  }
  try {
    const upstream = await fetch(base + '/rest/v1/notes?select=title,content&order=id', {
      headers: { apikey: key, Authorization: 'Bearer ' + key },
    });
    if (!upstream.ok) {
      response.status(502).json({ error: 'UPSTREAM_FAILED' });
      return;
    }
    response.status(200).json({ notes: await upstream.json() });
  } catch {
    response.status(502).json({ error: 'UPSTREAM_FAILED' });
  }
}
