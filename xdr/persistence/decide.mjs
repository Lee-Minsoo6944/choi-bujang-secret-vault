// 패턴은 xdr/persistence/patterns.json 에서 옮겨 적은 상수입니다. (근거: MITRE ATT&CK T1543, T1053)
const PATTERNS = [
  {
    "name": "임시 폴더 실행 파일을 가리키는 서비스·예약 작업",
    "basis": "T1543/T1053 임시 폴더의 프로그램을 서비스·예약 작업으로 등록"
  },
  {
    "name": "시작 폴더에 낯선 프로그램 추가",
    "basis": "T1547 시작 폴더 항목으로 지속성 확보"
  },
  {
    "name": "서명 없는 서비스 등록",
    "basis": "T1543.003 서명 없는 새 서비스 등록"
  }
];
const MITRE = ["T1543","T1053"];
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
  const path = String(data.path || '');
  if (/\\Temp\\/i.test(path) || /임시 폴더/.test(text)) found.push({ index: 0 });
  if (/\\Startup\\/i.test(path) || /시작 폴더|시작 프로그램/.test(text) && !/읽기만/.test(text)) found.push({ index: 1 });
  if (/서명이 없|서명 없는/.test(text) || toNumber(data.count) >= 3) found.push({ index: 2 });
  if (/다시 켜도 남도록|함께 가리킵니다/.test(text)) found.push({ index: 0 });
  return found;
}

export function decide(alert) {
  const rule = (alert && alert.rule) || {};
  const level = toNumber(rule.level);
  const mitre = Array.isArray(rule.mitre) ? rule.mitre : [];

  // 근거 기법 신호가 없거나 수준이 낮으면 정상 이벤트입니다.
  if (!mitre.some((m) => MITRE.includes(m)) || level < 5) {
    return { action: 'record', confidence: 0.05, reason: '지속성 심기 패턴과 맞지 않는 정상 이벤트' };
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
