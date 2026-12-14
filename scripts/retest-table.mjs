// 1~11단계 정상·금지 요청을 배포 주소로 실제 전송해 표(docs/RETEST_TABLE.md 형식)로 출력합니다.
// 사용: ALEPH_BASE_URL(배포 주소)과 ALEPH_TEST_TOKEN(시험 계정 접근 토큰, 환경변수에서만 읽음)을 설정한 뒤
//       npm run retest:table
// 토큰 값은 출력하지 않습니다. 환경변수가 없으면 아무 요청도 보내지 않고 모든 줄을 미실행으로 둡니다.
const base = process.env.ALEPH_BASE_URL;
const token = process.env.ALEPH_TEST_TOKEN;
const ZERO = '00000000-0000-4000-8000-000000000000';
const cases = [
  { id: 'anon_list', kind: '금지', expect: '401', method: 'GET', path: '/api/notes' },
  { id: 'anon_item', kind: '금지', expect: '401', method: 'GET', path: '/api/notes/' + ZERO },
  { id: 'anon_status', kind: '금지', expect: '401', method: 'GET', path: '/api/status' },
  { id: 'anon_device', kind: '금지', expect: '401', method: 'GET', path: '/api/device' },
  { id: 'anon_restore', kind: '금지', expect: '401', method: 'POST', path: '/api/restore', body: { id: ZERO } },
  { id: 'unregistered_device_read', kind: '금지', expect: '403', method: 'GET', path: '/api/notes', auth: true },
  { id: 'other_user_note', kind: '금지', expect: '404 또는 403', method: 'GET', path: '/api/notes/' + ZERO, auth: true },
  { id: 'own_status', kind: '정상', expect: '200', method: 'GET', path: '/api/status', auth: true },
];
const rows = [];
for (const item of cases) {
  if (!base || (item.auth && !token)) {
    rows.push({ ...item, actual: '미실행', requestId: '-', at: '-' });
    continue;
  }
  const headers = { 'Content-Type': 'application/json' };
  if (item.auth) headers.Authorization = 'Bearer ' + token;
  try {
    const response = await fetch(new URL(item.path, base), { method: item.method, headers,
      body: item.body ? JSON.stringify(item.body) : undefined, signal: AbortSignal.timeout(10000) });
    rows.push({ ...item, actual: String(response.status), requestId: response.headers.get('x-vercel-id') ?? '-', at: new Date().toISOString() });
  } catch {
    rows.push({ ...item, actual: '실패(연결 오류)', requestId: '-', at: new Date().toISOString() });
  }
}
process.stdout.write('| 시험 | 구분 | 기대 | 실제 | 요청 ID | 확인 시각 |\n|---|---|---|---|---|---|\n');
for (const row of rows) process.stdout.write('| ' + row.id + ' | ' + row.kind + ' | ' + row.expect + ' | ' + row.actual + ' | ' + row.requestId + ' | ' + row.at + ' |\n');
