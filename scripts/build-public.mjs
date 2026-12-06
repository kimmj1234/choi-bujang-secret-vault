import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { deploymentIdentity } from './deployment-identity.mjs';

const root = resolve(import.meta.dirname, '..');
const config = JSON.parse(await readFile(resolve(root, 'aleph.config.json'), 'utf8'));
await mkdir(resolve(root, 'public'), { recursive: true });
// From step 2 on, notes are never exported as a static file. The server API reads them from the DB.
await rm(resolve(root, 'public', 'data.json'), { force: true });
console.log('public/data.json not generated (step ' + config.step + ')');
if (!process.argv.includes('--local')) {
  const identity = deploymentIdentity(process.env, config);
  await writeFile(resolve(root, 'public', 'aleph.json'),
    JSON.stringify(identity, null, 2) + '\n', 'utf8');
  console.log('wrote public/aleph.json');
}
