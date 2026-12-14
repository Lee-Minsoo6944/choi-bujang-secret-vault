// 12단계: 탈환 작전실이 읽는 서버 요약입니다. 값은 이 서버 코드와 사본 파일에서 읽은 것만 담고,
// 실제로 실행해 확인하지 않은 항목은 not_run으로 표시합니다. 메모 본문·토큰은 담지 않습니다.
import { readFileSync } from 'node:fs';
import { createLoginVerifier } from './verify-login.mjs';
import { RULE_IDS } from './decider.mjs';
import { readVerifiedBackup } from './restore.mjs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
let verifier;

export function buildSummary() {
  const backup = readVerifiedBackup();
  return {
    source: 'student_server_code',
    step: config.step,
    decider: { ruleIds: [...RULE_IDS], allowedRoutes: config.allowedRoutes ?? [] },
    detection: { rule: 'burst_read', windowMinutes: 10, limitExclusive: 120, liveWiring: 'not_run' },
    revocation: { state: 'not_run', note: '운영 엔진의 회수 집행은 이 저장소에서 확인하지 못했습니다.' },
    restore: backup.ok
      ? { backupVerified: true, version: backup.backup.version, noteCount: backup.backup.notes.length, route: config.restoreRoute, liveRestore: 'not_run' }
      : { backupVerified: false, reason: backup.reason, route: config.restoreRoute, liveRestore: 'not_run' },
    retest: { table: 'docs/RETEST_TABLE.md', executed: 0, notRun: 41 },
  };
}

export async function handleStatus(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'GET') { response.setHeader('Allow', 'GET'); response.status(405).json({ error: 'METHOD_NOT_ALLOWED' }); return; }
  let auth = null;
  try {
    verifier ??= createLoginVerifier({ config, supabaseSecretKey: process.env.SUPABASE_SECRET_KEY });
    auth = await verifier(request.headers.authorization);
  } catch { auth = null; }
  if (!auth) { response.status(401).json({ error: 'LOGIN_REQUIRED' }); return; }
  response.status(200).json(buildSummary());
}
