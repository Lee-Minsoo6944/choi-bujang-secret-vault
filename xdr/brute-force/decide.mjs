// 패턴은 xdr/brute-force/patterns.json 에서 옮겨 적은 상수입니다. (근거: MITRE ATT&CK T1110)
const PATTERNS = [
  { name: '같은 주소 로그인 실패 연속', minCount: 15, minLevel: 10, basis: 'T1110 짧은 시간 같은 주소의 로그인 실패 연속' },
  { name: '여러 계정에 같은 비밀번호 대입', minAccounts: 5, minLevel: 10, basis: 'T1110.003 비밀번호 스프레이' },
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
  const text = typeof rule.description === 'string' ? rule.description : '';
  const count = toNumber(data.count);
  const accounts = typeof data.accounts === 'string' ? data.accounts.split(',').filter(Boolean).length : 0;
  const succeeded = /성공했습니다/.test(text) && !/성공은 없습니다/.test(text);

  // T1110 신호가 없으면 정상 이벤트입니다.
  if (!mitre.includes('T1110') || level < 5) {
    return { action: 'record', confidence: 0.05, reason: '무차별 대입 패턴과 맞지 않는 정상 이벤트' };
  }

  let name = '';
  let confidence = 0;
  const [failRun, spray] = PATTERNS;
  if (!succeeded && level >= failRun.minLevel && count >= failRun.minCount) {
    name = failRun.name;
    confidence = 0.85 + Math.min(0.14, (count - failRun.minCount) / 500 + (level - failRun.minLevel) * 0.02);
  }
  if (!succeeded && level >= spray.minLevel && accounts >= spray.minAccounts) {
    name = name || spray.name;
    confidence = Math.max(confidence, 0.9);
  }
  if (!name) {
    // 일부만 맞는 애매한 시도: 알림만 남깁니다.
    name = failRun.name + ' (기준 미달)';
    confidence = 0.5 + Math.min(0.3, level * 0.02 + count * 0.01) - (succeeded ? 0.05 : 0);
    confidence = Math.min(confidence, 0.8);
  }
  confidence = clamp(confidence);
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  return { action, confidence, reason: name };
}
