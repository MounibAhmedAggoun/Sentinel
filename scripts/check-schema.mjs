import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

const schemaPath = new URL('../docs/report.schema.json', import.meta.url);
const before = readFileSync(schemaPath);
const result = spawnSync('npm', ['run', 'export-schema'], { stdio: 'inherit' });
if (result.status !== 0) process.exit(result.status ?? 1);

const after = readFileSync(schemaPath);
if (!before.equals(after)) {
  console.error(
    'Report schema drift detected: docs/report.schema.json differs from the generated schema.',
  );
  process.exit(1);
}

console.log('Report schema matches the generated schema.');
