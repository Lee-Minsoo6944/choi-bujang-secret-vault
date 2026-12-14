import { readFileSync } from 'node:fs';
import { createLoginVerifier } from './verify-login.mjs';
import { approvalFor } from './device-status.mjs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
let verifier;

async function who(request) {
  try {
    verifier ??= createLoginVerifier({ config, supabaseSecretKey: process.env.SUPABASE_SECRET_KEY });
    return await verifier(request.headers.authorization);
  } catch {
    return null;
  }
}

async function db(path, method, payload) {
  const key = process.env.SUPABASE_SECRET_KEY;
  const upstream = await fetch(process.env.SUPABASE_URL + '/rest/v1/notes' + path, {
    method,
    headers: { apikey: key, Authorization: 'Bearer ' + key,
      'Content-Type': 'application/json', Prefer: 'return=representation' },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const rows = upstream.status === 204 ? [] : await upstream.json().catch(() => null);
  return { status: upstream.status, rows };
}

function readBody(request) {
  const raw = request.body;
  if (typeof raw === 'string') { try { return JSON.parse(raw); } catch { return null; } }
  return raw && typeof raw === 'object' ? raw : null;
}

const clean = (note) => ({ id: note.id, title: note.title, body: note.body });

export async function handleNotes(request, response, id) {
  response.setHeader('Cache-Control', 'no-store');
  const auth = await who(request);
  if (!auth) { response.status(401).json({ error: 'LOGIN_REQUIRED' }); return; }
  // 11단계: 서버가 기기 등록을 확인하지 못하면 자료 조회 전에 거부합니다.
  if (approvalFor(request.headers, process.env) !== 'registered') {
    response.status(403).json({ error: 'DEVICE_NOT_REGISTERED' });
    return;
  }
  if (id !== null && !UUID.test(String(id))) { response.status(404).json({ error: 'NOT_FOUND' }); return; }
  try {
    const method = request.method;
    if (id === null && method === 'GET') {
      const out = await db('?select=id,title,body&order=created_at&owner_id=eq.' + auth.userId, 'GET');
      if (out.status !== 200) throw new Error('db');
      response.status(200).json(out.rows);
      return;
    }
    if (id === null && method === 'POST') {
      const data = readBody(request);
      if (!data || typeof data.title !== 'string' || typeof data.body !== 'string'
          || !data.title.trim() || data.title.length > 200 || data.body.length > 5000
          || (data.id !== undefined && !UUID.test(String(data.id)))) {
        response.status(400).json({ error: 'INVALID_NOTE' });
        return;
      }
      const row = { owner_id: auth.userId, title: data.title, body: data.body };
      if (data.id !== undefined) row.id = data.id;
      const out = await db('', 'POST', [row]);
      if (out.status === 409) { response.status(409).json({ error: 'ID_EXISTS' }); return; }
      if (out.status !== 201 || !out.rows?.[0]) throw new Error('db');
      response.status(201).json(clean(out.rows[0]));
      return;
    }
    if (id !== null && method === 'GET') {
      const out = await db('?select=id,title,body&id=eq.' + id + '&owner_id=eq.' + auth.userId, 'GET');
      if (out.status !== 200) throw new Error('db');
      if (!out.rows.length) { response.status(404).json({ error: 'NOT_FOUND' }); return; }
      response.status(200).json(clean(out.rows[0]));
      return;
    }
    if (id !== null && method === 'PUT') {
      const data = readBody(request);
      if (!data || typeof data.title !== 'string' || typeof data.body !== 'string'
          || !data.title.trim() || data.title.length > 200 || data.body.length > 5000) {
        response.status(400).json({ error: 'INVALID_NOTE' });
        return;
      }
      const out = await db('?id=eq.' + id + '&owner_id=eq.' + auth.userId, 'PATCH', { title: data.title, body: data.body });
      if (out.status !== 200) throw new Error('db');
      if (!out.rows.length) { response.status(404).json({ error: 'NOT_FOUND' }); return; }
      response.status(200).json(clean(out.rows[0]));
      return;
    }
    if (id !== null && method === 'DELETE') {
      const out = await db('?id=eq.' + id + '&owner_id=eq.' + auth.userId, 'DELETE');
      if (out.status !== 200) throw new Error('db');
      if (!out.rows.length) { response.status(404).json({ error: 'NOT_FOUND' }); return; }
      response.status(200).json({ id });
      return;
    }
    response.setHeader('Allow', id === null ? 'GET, POST' : 'GET, PUT, DELETE');
    response.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
  } catch {
    response.status(502).json({ error: 'UPSTREAM_FAILED' });
  }
}
