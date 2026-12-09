// 패턴은 xdr/web-injection/patterns.json 에서 옮겨 적은 상수입니다. (근거: MITRE ATT&CK T1190)
const PATTERNS = [
  { name: '같은 주소의 주입 표기 반복', minCount: 8, minLevel: 10, basis: 'T1190 공개 웹 애플리케이션 악용: SQL·스크립트·경로 이탈 표기의 반복 요청' },
];
const BLOCK_AT = 0.85;
const ALERT_AT = 0.5;

function toNumber(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

function clamp(n) {
  return Math.max(0, Math.min(1, Math.round(n * 100) / 100));
}

export function decide(alert) {
  const rule = (alert && alert.rule) || {};
  const data = (alert && alert.data) || {};
  const level = toNumber(rule.level);
  const mitre = Array.isArray(rule.mitre) ? rule.mitre : [];
  const count = toNumber(data.count);

  // T1190 신호가 없거나 수준이 낮으면 정상 이벤트입니다.
  if (!mitre.includes('T1190') || level < 5) {
    return { action: 'record', confidence: 0.05, reason: '주입 패턴과 맞지 않는 정상 요청' };
  }
  const p = PATTERNS[0];
  let confidence;
  let name = p.name;
  if (level >= p.minLevel && count >= p.minCount) {
    confidence = 0.85 + Math.min(0.14, (count - p.minCount) / 200 + (level - p.minLevel) * 0.02);
  } else {
    // 표기는 있으나 반복이 없는 애매한 시도: 알림만 남깁니다.
    name = p.name + ' (반복 없음)';
    confidence = Math.min(0.8, 0.5 + level * 0.02 + count * 0.01);
  }
  confidence = clamp(confidence);
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  return { action, confidence, reason: name };
}
