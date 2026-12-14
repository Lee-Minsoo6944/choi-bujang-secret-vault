// 확인용 읽기 모듈입니다. decide.mjs 가 불러오지 않습니다. 원본 경보는 고치지 않습니다.
import { readFile } from 'node:fs/promises';

const SECRET = /(password|passwd|token|secret|key)\s*[:=]\s*\S+/i;

export async function readAlerts(file = 'xdr/fixtures/exfiltration.json') {
  const fixture = JSON.parse(await readFile(file, 'utf8'));
  return fixture.alerts.map((a) => ({
    time: a.timestamp,
    srcip: a.data?.srcip ?? '',
    account: a.data?.srcuser ?? '',
    level: a.rule?.level ?? 0,
    description: SECRET.test(a.rule?.description ?? '') ? '[숨김]' : (a.rule?.description ?? ''),
  }));
}

if (process.argv[1] && process.argv[1].endsWith('read-alerts.mjs')) {
  const rows = await readAlerts();
  for (const r of rows) console.log(`${r.time} ${r.srcip} ${r.account} L${r.level} ${r.description}`);
  console.log(`경보 ${rows.length}건 / 뽑은 줄 ${rows.length}줄`);
}
