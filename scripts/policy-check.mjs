import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { RULE_IDS } from '../src/decider.mjs';

// 안전 정책 사본(src/backup/policy-backup.json)을 검증하고 현재 정책과의 차이만 보여 줍니다.
// 사본이 없거나 해시가 맞지 않으면 중단합니다. 실제 운영 정책 파일은 고치지 않습니다.
// --restore 를 주면 시험용 사본(policy-test.json)만 검증한 버전으로 되돌릴 계획을 보여 줍니다.
const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const sha256 = (text) => createHash('sha256').update(text).digest('hex');

try {
  const backup = read('../src/backup/policy-backup.json');
  const expected = sha256(JSON.stringify({ ruleIds: backup.ruleIds, allowedRoutes: backup.allowedRoutes }));
  if (expected !== backup.sha256) throw new Error('정책 사본 해시가 맞지 않아 중단합니다.');
  const config = read('../aleph.config.json');
  const current = { ruleIds: [...RULE_IDS], allowedRoutes: config.allowedRoutes ?? [] };
  const diff = (key) => ({ missing: backup[key].filter((v) => !current[key].includes(v)),
    extra: current[key].filter((v) => !backup[key].includes(v)) });
  process.stdout.write('복원할 사본 버전: ' + backup.version + '\n');
  process.stdout.write('규칙 차이: ' + JSON.stringify(diff('ruleIds')) + '\n');
  process.stdout.write('허용 경로 차이: ' + JSON.stringify(diff('allowedRoutes')) + '\n');
  if (process.argv.includes('--restore')) process.stdout.write('시험용 사본만 위 사본 버전으로 되돌릴 계획입니다. 운영 정책과 감사 기록은 바꾸지 않습니다.\n');
} catch (error) {
  process.stderr.write('정책 사본 점검 첫 오류: ' + error.message + '\n');
  process.exitCode = 1;
}
