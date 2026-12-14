// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다.
// 계약(docs/DECIDER_REQUEST.md)에 있는 값만 읽습니다: deviceRegistered, stepUp, recentEvents, signals, method.
// 요청 본문의 userId, role, 기기 키, 토큰을 별도로 믿거나 저장하지 마세요.
export const RULE_IDS = Object.freeze(['device_registered', 'step_up_required']);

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

export async function decide(request) {
  if (!request || request.deviceRegistered !== true || request.method !== 'GET') {
    return response(request, 'deny', 'device_not_registered', ['device_registered']);
  }
  // 이상 신호가 둘 이상 겹칠 때만 추가 확인을 요구합니다. 지역 하나만으로는 차단하지 않습니다.
  if (anomalyCount(request) >= 2) {
    const step = request.stepUp;
    const fresh = step && step.verified === true && Number.isFinite(step.authAgeSeconds)
      && step.authAgeSeconds >= 0 && step.authAgeSeconds <= 900;
    if (!fresh) return response(request, 'step_up', 'step_up_required', ['step_up_required']);
    return response(request, 'allow', 'approved', ['device_registered', 'step_up_required']);
  }
  return response(request, 'allow', 'approved', ['device_registered']);
}
