import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { reportJsonSchema } from '@sentinel/scanner';
import { format, resolveConfig } from 'prettier';

const out = path.resolve('docs', 'report.schema.json');
const json = `${JSON.stringify(reportJsonSchema(), null, 2)}\n`;
const config = (await resolveConfig(out)) ?? {};
const formatted = await format(json, { ...config, filepath: out });

await mkdir(path.dirname(out), { recursive: true });
await writeFile(out, formatted, 'utf8');

console.log(`wrote ${out}`);
