// 판단 결과(result.json)에서 명확한 공격(block)만 거부 후보로 옮기고, 알림을 xdr/alerts.log 에 쌓습니다.
// 정상 활동(record)과 애매한 시도(alert)는 거부 규칙에 넣지 않습니다. 판정기의 기존 규칙은 고치지 않습니다.
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const DAY = 24 * 60 * 60 * 1000;

export async function respond() {
  const result = JSON.parse(await readFile(join(root, 'xdr', 'web-injection', 'result.json'), 'utf8'));
  const fixture = JSON.parse(await readFile(join(root, 'xdr', 'fixtures', 'web-injection.json'), 'utf8'));
  const byId = new Map(fixture.alerts.map((alert) => [alert.id, alert]));
  const rules = [];
  const lines = [];
  for (const decision of result.decisions) {
    const alert = byId.get(decision.alertId);
    if (!alert || decision.action === 'record') continue;
    const srcip = alert.data && alert.data.srcip;
    lines.push([alert.timestamp, 'web-injection', decision.action, decision.alertId, srcip, decision.reason].join(' | '));
    if (decision.action === 'block' && srcip) {
      rules.push({ effect: 'deny', srcip, evidenceAlertId: decision.alertId,
        expiresAt: new Date(Date.parse(alert.timestamp) + DAY).toISOString() });
    }
  }
  await writeFile(join(root, 'xdr', 'web-injection', 'deny-rules.json'), JSON.stringify({ moduleKey: 'web-injection', rules }, null, 2) + '\n');
  if (lines.length) await appendFile(join(root, 'xdr', 'alerts.log'), lines.join('\n') + '\n');
  return { rules: rules.length, alerts: lines.length };
}

if (process.argv[1] && process.argv[1].endsWith('respond.mjs')) {
  console.log(JSON.stringify(await respond()));
}
