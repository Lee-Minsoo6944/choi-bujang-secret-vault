// decide 결과 중 block 만 ZTNA 판정기의 거부 규칙 목록(xdr/deny-rules.json)에 넣고,
// 알림은 xdr/alerts.log 에 한 줄씩 쌓습니다. 판정기의 기존 규칙(src/decider.mjs)은 고치지 않습니다.
// 규칙에는 만료 시각과 근거 경보 번호가 붙고, 정상 이벤트(record)는 규칙을 만들지 않습니다.
import { readFile, writeFile, appendFile } from 'node:fs/promises';
import { decide } from './decide.mjs';

const TTL_MS = 60 * 60 * 1000;

export async function respond(alerts, { rulesFile = 'xdr/deny-rules.json', logFile = 'xdr/alerts.log', now = Date.now() } = {}) {
  let rules = [];
  try { rules = JSON.parse(await readFile(rulesFile, 'utf8')); } catch { rules = []; }
  rules = rules.filter((r) => Date.parse(r.expiresAt) > now);
  const lines = [];
  for (const alert of alerts) {
    const d = decide(alert);
    const ip = alert.data?.srcip;
    if (d.action === 'block' && ip && !rules.some((r) => r.srcip === ip && r.module === 'exfiltration')) {
      rules.push({ module: 'exfiltration', srcip: ip, effect: 'deny', alertId: alert.id, expiresAt: new Date(now + TTL_MS).toISOString() });
    }
    if (d.action !== 'record') lines.push(`${new Date(now).toISOString()} ${d.action} ${alert.id} ${ip ?? ''} ${d.reason}`);
  }
  await writeFile(rulesFile, JSON.stringify(rules, null, 2) + '\n', 'utf8');
  if (lines.length) await appendFile(logFile, lines.join('\n') + '\n', 'utf8');
  return { rules, lines };
}
