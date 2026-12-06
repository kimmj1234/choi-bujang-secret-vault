// 확인용 읽기 모듈입니다. decide.mjs 는 이 파일을 불러오지 않습니다. 원본 경보는 고치지 않습니다.
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

export async function readAlerts() {
  const fixture = JSON.parse(await readFile(join(root, 'xdr', 'fixtures', 'web-injection.json'), 'utf8'));
  return fixture.alerts.map((alert) => ({
    id: alert.id,
    time: alert.timestamp,
    srcip: alert.data && alert.data.srcip,
    account: alert.data && alert.data.srcuser,
    level: alert.rule && alert.rule.level,
    description: alert.rule && alert.rule.description,
  }));
}

if (process.argv[1] && process.argv[1].endsWith('read-alerts.mjs')) {
  const rows = await readAlerts();
  for (const row of rows) console.log(JSON.stringify(row));
  console.log('경보 ' + rows.length + '건');
}
