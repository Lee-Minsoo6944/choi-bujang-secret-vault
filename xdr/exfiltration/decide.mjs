// 패턴은 xdr/exfiltration/patterns.json 에서 옮겨 적은 상수입니다. (근거: MITRE ATT&CK T1048, T1041)
const PATTERNS = [
  {
    "name": "처음 보는 목적지로 대용량 전송",
    "basis": "T1048 대체 프로토콜을 통한 유출: 대용량 외부 전송"
  },
  {
    "name": "대량 파일 한꺼번에 전송",
    "basis": "T1041 명령 통로를 통한 유출: 자료 묶음 전송"
  },
  {
    "name": "같은 목적지 반복 전송",
    "basis": "T1041 반복 전송으로 나눠 빼돌리기"
  }
];
const MITRE = ["T1048","T1041"];
const BLOCK_AT = 0.85;
const ALERT_AT = 0.5;

function toNumber(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

function clamp(n) {
  return Math.max(0, Math.min(1, Math.round(n * 100) / 100));
}

// 뚜렷한 신호의 개수와 이름을 셉니다.
function signals(alert) {
  const rule = (alert && alert.rule) || {};
  const data = (alert && alert.data) || {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const found = [];
  if (toNumber(data.bytes) >= 50000000) found.push({ index: 0 });
  if (toNumber(data.files) >= 50) found.push({ index: 1 });
  if (toNumber(data.count) >= 5) found.push({ index: 2 });
  return found;
}

export function decide(alert) {
  const rule = (alert && alert.rule) || {};
  const level = toNumber(rule.level);
  const mitre = Array.isArray(rule.mitre) ? rule.mitre : [];

  // 근거 기법 신호가 없거나 수준이 낮으면 정상 이벤트입니다.
  if (!mitre.some((m) => MITRE.includes(m)) || level < 5) {
    return { action: 'record', confidence: 0.05, reason: '자료 유출 패턴과 맞지 않는 정상 이벤트' };
  }

  const found = signals(alert);
  let confidence;
  let name;
  if (level >= 10 && found.length > 0) {
    // 명확한 공격: 수준이 높고 뚜렷한 신호가 있습니다.
    name = PATTERNS[Math.min(found[0].index, PATTERNS.length - 1)].name;
    confidence = 0.85 + Math.min(0.14, (level - 10) * 0.02 + (found.length - 1) * 0.03);
  } else {
    // 애매한 시도: 일부만 맞으므로 알림만 남깁니다.
    name = PATTERNS[0].name + ' (기준 미달)';
    confidence = Math.min(0.8, 0.5 + level * 0.02 + found.length * 0.02);
  }
  confidence = clamp(confidence);
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  return { action, confidence, reason: name };
}
