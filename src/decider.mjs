// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다.
// 계약(docs/DECIDER_REQUEST.md)에 있는 값만 읽습니다: deviceRegistered, stepUp, recentEvents, signals, method.
// 요청 본문의 userId, role, 기기 키, 토큰을 별도로 믿거나 저장하지 마세요.
export const RULE_IDS = Object.freeze(['device_registered', 'step_up_required', 'resource_zones']);

const BURST_KINDS = new Set(['risk_signal', 'read', 'note_read', 'bulk_read']);
const BURST_LIMIT = 10;

function response(request, decision, reasonCode, ruleIds) {
  return {
    schema: 'aleph.decision.v1',
    requestId: request && request.requestId,
    decision,
    reasonCode,
    ruleIds,
  };
}

// 엔진이 출처를 밝힌 신호만 근거로 씁니다. source가 none이거나 값이 없으면 정상값으로 채우지 않고 신호 없음으로 봅니다.
function anomalyCount(request) {
  const signals = request.signals;
  let count = 0;
  if (signals && typeof signals === 'object' && signals.source !== 'none' && typeof signals.source === 'string') {
    if (Number.isInteger(signals.hour) && (signals.hour < 6 || signals.hour >= 23)) count += 1;
    if (signals.network === 'unusual') count += 1;
  }
  const events = Array.isArray(request.recentEvents) ? request.recentEvents : [];
  const burst = events.reduce((sum, event) => (
    event && BURST_KINDS.has(event.kind) && Number.isFinite(event.count) && Number.isFinite(event.ageSeconds)
      && event.ageSeconds <= 900 ? sum + event.count : sum), 0);
  if (burst >= BURST_LIMIT) count += 1;
  return count;
}

const NOTICE_NAMES = new Set(['notices', 'notice', 'announcements', 'announcement', 'class-notices', 'class-notice']);
const INSTRUCTOR_NAMES = new Set(['instructor', 'instructors', 'teacher', 'teachers', 'admin', 'staff']);
const RESTORE_NAMES = new Set(['restore']);
const RESERVED_ID = new Set(['export', 'import', 'all', 'list', 'search', 'bulk', 'admin', 'new']);

// 요청의 정확한 경로 모양만 봅니다. 쿼리와 요청 본문은 기능을 고르는 데 쓰지 않습니다.
function zoneOf(request) {
  const path = request.path;
  if (typeof path !== 'string' || !path.startsWith('/') || /[\\%?#]|\/\/|\.\./u.test(path)) return null;
  const parts = path.slice(1).replace(/\/$/u, '').split('/');
  if (parts[0] === 'api') parts.shift();
  const [head, id, ...rest] = parts;
  if (!head || rest.length > 0) return { zone: 'unknown' };
  const name = head.toLowerCase();
  if (name === 'notes') return { zone: 'note', hasId: id !== undefined, id };
  if (NOTICE_NAMES.has(name)) return { zone: 'notice' };
  if (RESTORE_NAMES.has(name) && id === undefined) return { zone: 'restore' };
  if (INSTRUCTOR_NAMES.has(name)) return { zone: 'instructor' };
  return { zone: 'unknown' };
}

// 메모는 자료 ID 하나를 고르는 경로만, 반 공지는 읽기만, 강사 자료와 알 수 없는 경로는 모두 거부합니다.
// 메모 주인 비교는 판정기가 아니라 자료 API에서 합니다.
function zoneAllows(request) {
  const found = zoneOf(request);
  if (!found) return false;
  if (found.zone === 'note') {
    return found.hasId && typeof found.id === 'string' && found.id.length > 0
      && !RESERVED_ID.has(found.id.toLowerCase()) && ['GET', 'PUT', 'DELETE'].includes(request.method);
  }
  if (found.zone === 'notice') return request.method === 'GET';
  // 복원 경로는 POST 하나만 허용합니다. 소유자·해시 대조는 복원 API에서 합니다.
  if (found.zone === 'restore') return request.method === 'POST';
  return false;
}

export async function decide(request) {
  if (!request || request.deviceRegistered !== true) {
    return response(request, 'deny', 'device_not_registered', ['device_registered']);
  }
  if (!zoneAllows(request)) {
    return response(request, 'deny', 'route_not_allowed', ['resource_zones']);
  }
  // 이상 신호가 둘 이상 겹칠 때만 추가 확인을 요구합니다. 지역 하나만으로는 차단하지 않습니다.
  if (anomalyCount(request) >= 2) {
    const step = request.stepUp;
    const fresh = step && step.verified === true && Number.isFinite(step.authAgeSeconds)
      && step.authAgeSeconds >= 0 && step.authAgeSeconds <= 900;
    if (!fresh) return response(request, 'step_up', 'step_up_required', ['step_up_required']);
    return response(request, 'allow', 'approved', ['device_registered', 'step_up_required']);
  }
  return response(request, 'allow', 'approved', ['device_registered', 'resource_zones']);
}
