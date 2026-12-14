// The student changes this check as each stage adds an attack to the same app.
// Never return tokens, private keys, real names, or note bodies.
const ZERO = '00000000-0000-4000-8000-000000000000';

async function stepOneCheck(config) {
  let app;
  try {
    app = new URL(config.publicAppUrl);
  } catch {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (app.protocol !== 'https:' || app.username || app.password || app.search || app.hash
      || app.pathname !== '/' || app.hostname.endsWith('.example')) {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (typeof config.sampleMarker !== 'string' || !config.sampleMarker) throw new Error('가상 메모의 확인 표시를 넣어 주세요.');
  const response = await fetch(new URL('/data.json', app), {
    redirect: 'error', signal: AbortSignal.timeout(10000),
  });
  let visible = false;
  if (response.ok) {
    try {
      const data = await response.json();
      visible = data?.sampleMarker === config.sampleMarker && Array.isArray(data.notes)
        && data.notes.length > 0;
    } catch {
      // A non-JSON response is a failed check, not a successful deployment.
    }
  }
  return [{ attackId: 'anonymous_note_read', expected: '비로그인 화면에서 가상 메모를 확인',
    observed: visible ? '비로그인 요청에서 공개 가상 메모 확인 표시가 보임' : `비로그인 요청에서 확인 표시가 보이지 않음 (HTTP ${response.status})` }];
}

// 12단계: 로그인 없이 보낸 GET 요청이 거부되는지 배포 주소로 실제 전송합니다. 보내지 못하면 not_run으로 남깁니다.
async function anonymousChecks(config) {
  const cases = [
    { attackId: 'anon_notes_list', method: 'GET', path: '/api/notes', expected: '로그인 없는 목록 조회는 거부(401)' },
    { attackId: 'anon_note_item', method: 'GET', path: '/api/notes/' + ZERO, expected: '로그인 없는 메모 조회는 거부(401)' },
    { attackId: 'anon_note_write', method: 'NOT_SENT', path: '/api/notes/' + ZERO, expected: '로그인 없는 메모 수정은 거부(401)' },
    { attackId: 'anon_restore', method: 'NOT_SENT', path: '/api/restore', expected: '로그인 없는 복원 요청은 거부(401)' },
    { attackId: 'anon_device_status', method: 'GET', path: '/api/device', expected: '로그인 없는 기기 상태 조회는 거부(401)' },
  ];
  let app;
  try { app = new URL(config.publicAppUrl); } catch { app = null; }
  const results = [];
  for (const item of cases) {
    if (!app || app.protocol !== 'https:') {
      results.push({ attackId: item.attackId, expected: item.expected, observed: 'not_run: 배포 주소가 올바르지 않음' });
      continue;
    }
    // 쓰기 점검은 보내지 않고 not_run으로 남깁니다. GET 점검만 실제로 전송합니다.
    if (item.method !== 'GET') {
      results.push({ attackId: item.attackId, expected: item.expected, observed: 'not_run: 쓰기 요청은 보내지 않음' });
      continue;
    }
    try {
      const response = await fetch(new URL(item.path, app), {
        method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10000),
        alephEvidence: { caseId: item.attackId, requestKey: 'probe' },
      });
      results.push({ attackId: item.attackId, expected: item.expected, observed: 'HTTP ' + response.status });
    } catch {
      results.push({ attackId: item.attackId, expected: item.expected, observed: 'not_run: 요청을 보내지 못함' });
    }
  }
  return results;
}

export async function runAttackChecks(config) {
  if (config.step === 1) return stepOneCheck(config);
  return anonymousChecks(config);
}
