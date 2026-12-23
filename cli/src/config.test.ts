import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Command } from 'commander';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { applyConfig, loadConfig } from './config.js';

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sentinel-config-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function write(content: unknown): Promise<string> {
  const file = path.join(dir, 'sentinel.json');
  await writeFile(file, typeof content === 'string' ? content : JSON.stringify(content));
  return file;
}

describe('loadConfig', () => {
  it('reads a valid file from disk', async () => {
    const file = await write({
      ports: '80,443',
      format: 'markdown',
      ct: true,
      maxRedirects: 3,
      userAgent: 'MyProgram-tester/1.0',
    });

    expect(await loadConfig(file)).toEqual({
      ok: true,
      config: {
        ports: '80,443',
        format: 'markdown',
        ct: true,
        maxRedirects: 3,
        userAgent: 'MyProgram-tester/1.0',
      },
    });
  });

  it('accepts an empty object', async () => {
    expect(await loadConfig(await write({}))).toEqual({ ok: true, config: {} });
  });

  it('resolves baseline and suppressions paths relative to the config file', async () => {
    const file = await write({
      baseline: 'reports/base.json',
      suppressions: 'rules/suppress.json',
    });

    expect(await loadConfig(file)).toEqual({
      ok: true,
      config: {
        baseline: path.join(dir, 'reports/base.json'),
        suppressions: path.join(dir, 'rules/suppress.json'),
      },
    });
  });

  it('reports a missing file, a directory and a file that is not JSON', async () => {
    expect(await loadConfig(path.join(dir, 'nope.json'))).toEqual({
      ok: false,
      error: 'file not found',
    });
    expect(await loadConfig(dir)).toEqual({ ok: false, error: 'not a regular file' });
    expect(await loadConfig(await write('not json'))).toEqual({
      ok: false,
      error: 'file is not valid JSON',
    });
  });

  it('rejects a file that is not an object', async () => {
    for (const content of [[], 'null', '"text"', '7']) {
      const outcome = await loadConfig(await write(content));
      expect(outcome.ok).toBe(false);
      expect(!outcome.ok && outcome.error).toContain('not a valid config file');
    }
  });

  it('rejects a key it does not know, so a typo cannot change a scan', async () => {
    const outcome = await loadConfig(await write({ format: 'table', fromat: 'html' }));

    expect(outcome.ok).toBe(false);
    expect(!outcome.ok && outcome.error).toContain('not a valid config file');
  });

  it('does not allow --allow-private in a file', async () => {
    for (const key of ['allowPrivate', 'allow-private']) {
      const outcome = await loadConfig(await write({ [key]: true }));
      expect(outcome.ok).toBe(false);
    }
  });

  it('rejects values of the wrong type', async () => {
    const wrong = [
      { ports: 443 },
      { ports: [80, 443] },
      { ct: 'yes' },
      { probeLegacyTls: 1 },
      { maxRedirects: '3' },
      { timeout: '10' },
    ];
    for (const content of wrong) {
      expect((await loadConfig(await write(content))).ok).toBe(false);
    }
  });
});

describe('applyConfig, with a real Commander command', () => {
  function parse(argv: string[]) {
    const command = new Command();
    command
      .option('--format <name>', 'output format', 'table')
      .option('--ports <list>')
      .option('--max-redirects <n>')
      .option('--ct', 'ct', false);
    command.parse(argv, { from: 'user' });
    return {
      options: command.opts<Record<string, unknown>>(),
      sourceOf: (name: string) => command.getOptionValueSource(name),
    };
  }

  it('lets a value from the file replace a default and an unset option', () => {
    const { options, sourceOf } = parse([]);

    const result = applyConfig(options, { format: 'markdown', ports: '80,443' }, sourceOf);

    expect(result.options).toMatchObject({ format: 'markdown', ports: '80,443' });
    expect(result.applied.sort()).toEqual(['format', 'ports']);
  });

  it('keeps a value given on the command line over the file', () => {
    const { options, sourceOf } = parse(['--format', 'html', '--ports', '22']);

    const result = applyConfig(options, { format: 'markdown', ports: '80,443' }, sourceOf);

    expect(result.options).toMatchObject({ format: 'html', ports: '22' });
    expect(result.applied).toEqual([]);
  });

  it('knows a multi-word flag was given on the command line', () => {
    const { options, sourceOf } = parse(['--max-redirects', '3']);

    const result = applyConfig(options, { maxRedirects: 5 }, sourceOf);

    expect(result.options).toMatchObject({ maxRedirects: '3' });
    expect(result.applied).toEqual([]);
  });

  it('turns a number from the file into text, as the flag checks expect', () => {
    const { options, sourceOf } = parse([]);

    const result = applyConfig(options, { maxRedirects: 5 }, sourceOf);

    expect(result.options).toMatchObject({ maxRedirects: '5' });
  });

  it('applies a switch from the file, and keeps one given on the command line', () => {
    const fromFile = applyConfig(parse([]).options, { ct: true }, parse([]).sourceOf);
    const cli = parse(['--ct']);
    const fromCli = applyConfig(cli.options, { ct: false }, cli.sourceOf);

    expect(fromFile.options).toMatchObject({ ct: true });
    expect(fromCli.options).toMatchObject({ ct: true });
  });

  it('does not change the object it was given', () => {
    const { options, sourceOf } = parse([]);
    const before = { ...options };

    applyConfig(options, { format: 'markdown' }, sourceOf);

    expect(options).toEqual(before);
  });
});
