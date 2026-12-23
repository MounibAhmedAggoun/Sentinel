import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadScope } from './scope.js';

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sentinel-scope-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function write(content: unknown): Promise<string> {
  const file = path.join(dir, 'scope.json');
  await writeFile(file, typeof content === 'string' ? content : JSON.stringify(content));
  return file;
}

describe('loadScope', () => {
  it('reads and normalizes a valid scope file', async () => {
    const file = await write({
      include: ['EXAMPLE.COM.', '*.example.com'],
      exclude: ['ADMIN.example.com'],
    });

    expect(await loadScope(file)).toEqual({
      ok: true,
      scope: {
        include: ['example.com', '*.example.com'],
        exclude: ['admin.example.com'],
      },
    });
  });

  it('defaults exclude to an empty list', async () => {
    const file = await write({ include: ['example.com'] });

    expect(await loadScope(file)).toEqual({
      ok: true,
      scope: { include: ['example.com'], exclude: [] },
    });
  });

  it('reports missing files and invalid JSON', async () => {
    expect(await loadScope(path.join(dir, 'missing.json'))).toEqual({
      ok: false,
      error: 'file not found',
    });
    expect(await loadScope(await write('{bad'))).toEqual({
      ok: false,
      error: 'file is not valid JSON',
    });
  });

  it('rejects unknown keys, empty include lists, and overly broad wildcards', async () => {
    for (const content of [
      { include: ['example.com'], extra: true },
      { include: [] },
      { include: ['*'] },
      { include: ['*.com'] },
      { include: ['example.com'], exclude: ['https://admin.example.com'] },
    ]) {
      const outcome = await loadScope(await write(content));
      expect(outcome.ok).toBe(false);
    }
  });
});
