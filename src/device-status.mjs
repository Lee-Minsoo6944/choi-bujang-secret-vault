// 11단계: 기기 승인 상태를 서버가 판단해 알려 줍니다. 브라우저가 보낸 승인 표시는 믿지 않습니다.
import { readFileSync } from 'node:fs';
import { createLoginVerifier } from './verify-login.mjs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
let verifier;

// 등록 기기 목록은 서버 환경변수(REGISTERED_DEVICE_IDS, 쉼표로 구분한 16자리 소문자 16진수 기기 ID)에만 있습니다.
// 기기 ID는 운영 엔진이 확인해 붙인 x-aleph-device-id 헤더에서만 읽고, 개인키나 토큰은 다루지 않습니다.
// 목록이 없거나 일치하지 않으면 승인 대기(pending)입니다.
export function approvalFor(headers, env) {
  const id = String(headers['x-aleph-device-id'] ?? '');
  const registry = String(env.REGISTERED_DEVICE_IDS ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  return /^[0-9a-f]{16}$/u.test(id) && registry.includes(id) ? 'registered' : 'pending';
}

export async function handleDevice(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'GET') { response.setHeader('Allow', 'GET'); response.status(405).json({ error: 'METHOD_NOT_ALLOWED' }); return; }
  let auth = null;
  try {
    verifier ??= createLoginVerifier({ config, supabaseSecretKey: process.env.SUPABASE_SECRET_KEY });
    auth = await verifier(request.headers.authorization);
  } catch { auth = null; }
  if (!auth) { response.status(401).json({ error: 'LOGIN_REQUIRED' }); return; }
  response.status(200).json({ approval: approvalFor(request.headers, process.env) });
}
