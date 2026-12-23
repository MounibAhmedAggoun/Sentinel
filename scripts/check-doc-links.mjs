import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const root = resolve(process.argv[2] ?? 'docs/api');
if (!existsSync(root) || !statSync(root).isDirectory()) {
  console.error(`API documentation directory not found: ${root}`);
  process.exit(1);
}

const htmlFiles = [];
const walk = (directory) => {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) walk(path);
    else if (entry.isFile() && entry.name.endsWith('.html')) htmlFiles.push(path);
  }
};
walk(root);

const broken = [];
for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf8');
  for (const match of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    let link = match[1].replaceAll('&amp;', '&');
    if (
      !link ||
      link.startsWith('#') ||
      link.startsWith('http://') ||
      link.startsWith('https://') ||
      link.startsWith('mailto:') ||
      link.startsWith('javascript:')
    ) {
      continue;
    }

    link = link.split(/[?#]/, 1)[0];
    if (!link) continue;

    const target = resolve(dirname(file), decodeURIComponent(link));
    if (
      !target.startsWith(`${root}/`) &&
      target !== root &&
      !target.startsWith(`${root}${process.platform === 'win32' ? '\\' : '/'}`)
    ) {
      broken.push(`${file}: escapes generated docs: ${match[1]}`);
      continue;
    }

    const exists = existsSync(target)
      ? true
      : link.endsWith('/')
        ? existsSync(join(target, 'index.html'))
        : existsSync(`${target}.html`);
    if (!exists) broken.push(`${file}: missing ${match[1]}`);
  }
}

if (broken.length > 0) {
  console.error(broken.join('\n'));
  process.exit(1);
}

console.log(`Checked ${htmlFiles.length} generated HTML pages; all local links resolve.`);
