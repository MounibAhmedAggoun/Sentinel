import { cp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { marked } from 'marked';

const root = process.cwd();
const out = path.join(root, 'docs-site');
const rulesDir = path.join(root, 'docs', 'rules');

await rm(out, { recursive: true, force: true });
await mkdir(path.join(out, 'rules'), { recursive: true });

const shell = (title, body) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} | Sentinel</title>
  <style>
    body{font-family:system-ui,sans-serif;max-width:980px;margin:0 auto;padding:2rem;color:#18202a;line-height:1.55}
    nav a{margin-right:1rem} pre{overflow:auto;background:#f3f5f7;padding:1rem} table{border-collapse:collapse} th,td{border:1px solid #ccd3da;padding:.4rem}
    a{color:#0969da} code{background:#eff1f3;padding:.1rem .25rem}
  </style>
</head>
<body>
  <nav><a href="/Sentinel/">Sentinel</a><a href="/Sentinel/rules/">Rules</a><a href="/Sentinel/threat-model.html">Threat model</a><a href="/Sentinel/api/">API</a></nav>
  ${body}
</body>
</html>`;

const ruleFiles = (await readdir(rulesDir))
  .filter((name) => /^[A-Z]+-\d{3}\.md$/.test(name))
  .sort();

const ruleLinks = [];
for (const file of ruleFiles) {
  const markdown = await readFile(path.join(rulesDir, file), 'utf8');
  const title = markdown.match(/^#\s+(.+)$/m)?.[1] ?? file;
  await writeFile(
    path.join(out, 'rules', file.replace(/\.md$/, '.html')),
    shell(title, await marked.parse(markdown)),
  );
  ruleLinks.push(`<li><a href="${file.replace(/\.md$/, '.html')}">${title}</a></li>`);
}

const threatModel = await readFile(path.join(root, 'docs', 'threat-model.md'), 'utf8');
await writeFile(
  path.join(out, 'threat-model.html'),
  shell('Threat model', await marked.parse(threatModel)),
);
await cp(path.join(root, 'docs', 'api'), path.join(out, 'api'), { recursive: true });
await cp(path.join(root, 'docs', 'report.schema.json'), path.join(out, 'report.schema.json'));

const rulesIndex = shell(
  'Rules',
  `<h1>Rule documentation</h1><p>${ruleFiles.length} rule pages.</p><ul>${ruleLinks.join('')}</ul>`,
);
await writeFile(path.join(out, 'rules', 'index.html'), rulesIndex);

const home = shell(
  'Documentation',
  `<h1>Sentinel documentation</h1>
   <p>Defensive, evidence-first web security reconnaissance.</p>
   <ul>
     <li><a href="rules/">Rule documentation</a></li>
     <li><a href="threat-model.html">Threat model</a></li>
     <li><a href="api/">API reference</a></li>
     <li><a href="report.schema.json">Report JSON schema</a></li>
   </ul>`,
);
await writeFile(path.join(out, 'index.html'), home);

console.log(`built ${out} with ${ruleFiles.length} rule pages`);
