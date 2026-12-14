import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createLoginVerifier } from './verify-login.mjs';

// 10단계: 검증한 사본에서 시험 계정 B의 메모 한 건만 복원합니다.
// 사본이 없거나 버전·해시가 맞지 않으면 아무것도 바꾸지 않고 멈춥니다.
const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const noteHash = (note) => sha256(JSON.stringify({ id: note.id, owner_id: note.owner_id, title: note.title, body: note.body }));
let verifier;

// 사본을 파일에서 다시 읽고 전체 해시와 메모별 해시를 검증합니다.
export function readVerifiedBackup(url = new URL('./backup/notes-backup.json', import.meta.url)) {
  let backup;
  try { backup = JSON.parse(readFileSync(url, 'utf8')); } catch { return { ok: false, reason: 'BACKUP_MISSING' }; }
  if (!backup || typeof backup.version !== 'string' || !Array.isArray(backup.notes)) return { ok: false, reason: 'BACKUP_INVALID' };
  if (sha256(JSON.stringify(backup.notes)) !== backup.manifestSha256) return { ok: false, reason: 'BACKUP_HASH_MISMATCH' };
  for (const note of backup.notes) {
    if (noteHash(note) !== note.contentSha256) return { ok: false, reason: 'BACKUP_NOTE_HASH_MISMATCH' };
  }
  return { ok: true, backup };
}

// 복원 계획: 지정한 한 건의 ID·소유자·내용 해시를 사본과 대조합니다. 아직 아무것도 바꾸지 않습니다.
export function planRestore(backup, id, ownerId) {
  if (typeof id !== 'string' || !UUID.test(id)) return { ok: false, reason: 'INVALID_ID' };
  const target = backup.notes.find((note) => note.id === id);
  if (!target) return { ok: false, reason: 'NOT_IN_BACKUP' };
  if (target.owner_id !== ownerId) return { ok: false, reason: 'OWNER_MISMATCH' };
  if (noteHash(target) !== target.contentSha256) return { ok: false, reason: 'HASH_MISMATCH' };
  return { ok: true, target, plan: { version: backup.version, restore: [target.id], untouched: 'other notes and audit records', hash: target.contentSha256 } };
}

async function who(request) {
  try {
    verifier ??= createLoginVerifier({ config, supabaseSecretKey: process.env.SUPABASE_SECRET_KEY });
    return await verifier(request.headers.authorization);
  } catch {
    return null;
  }
}

function readBody(request) {
  const raw = request.body;
  if (typeof raw === 'string') { try { return JSON.parse(raw); } catch { return null; } }
  return raw && typeof raw === 'object' ? raw : null;
}

// POST 복원 경로. body: { id, confirm }. confirm이 true가 아니면 계획만 돌려줍니다.
export async function handleRestore(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'POST') { response.setHeader('Allow', 'POST'); response.status(405).json({ error: 'METHOD_NOT_ALLOWED' }); return; }
  const auth = await who(request);
  if (!auth) { response.status(401).json({ error: 'LOGIN_REQUIRED' }); return; }
  const data = readBody(request);
  if (!data) { response.status(400).json({ error: 'INVALID_REQUEST' }); return; }
  const checked = readVerifiedBackup();
  if (!checked.ok) { response.status(409).json({ error: 'RESTORE_STOPPED', reason: checked.reason }); return; }
  const planned = planRestore(checked.backup, data.id, auth.userId);
  if (!planned.ok) { response.status(planned.reason === 'OWNER_MISMATCH' ? 403 : 404).json({ error: 'RESTORE_STOPPED', reason: planned.reason }); return; }
  if (data.confirm !== true) { response.status(200).json({ confirmed: false, plan: planned.plan }); return; }
  try {
    const key = process.env.SUPABASE_SECRET_KEY;
    const { id, owner_id, title, body } = planned.target;
    const upstream = await fetch(process.env.SUPABASE_URL + '/rest/v1/notes?on_conflict=id', {
      method: 'POST',
      headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json',
        Prefer: 'resolution=merge-duplicates,return=representation' },
      body: JSON.stringify([{ id, owner_id, title, body }]),
    });
    const rows = await upstream.json().catch(() => null);
    if (!upstream.ok || !Array.isArray(rows) || rows.length !== 1) throw new Error('db');
    // 감사 기록: 내용 없이 ID와 해시만 남깁니다. 기존 감사 기록은 지우지 않습니다.
    console.log(JSON.stringify({ audit: 'restore_note', id, version: checked.backup.version, hash: planned.target.contentSha256 }));
    response.status(200).json({ restored: id, hash: planned.target.contentSha256 });
  } catch {
    response.status(502).json({ error: 'UPSTREAM_FAILED' });
  }
}
