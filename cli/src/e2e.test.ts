import http from 'node:http';
import dgram from 'node:dgram';
import { writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);
const repoRoot = path.resolve(import.meta.dirname, '../..');
const cli = path.join(repoRoot, 'cli', 'dist', 'index.js');

function readQuestion(message: Buffer): { name: string; type: number; end: number } | null {
  const labels: string[] = [];
  let offset = 12;
  for (;;) {
    const length = message[offset];
    if (length === undefined) return null;
    offset += 1;
    if (length === 0) break;
    labels.push(message.subarray(offset, offset + length).toString('ascii'));
    offset += length;
  }
  if (offset + 4 > message.length) return null;
  return { name: labels.join('.'), type: message.readUInt16BE(offset), end: offset + 4 };
}

describe('built CLI end to end', () => {
  let tempDir: string;
  let httpServer: http.Server;
  let httpPort: number;
  let dnsServer: dgram.Socket;
  let dnsAddress: string;

  beforeAll(async () => {
    await execFileAsync('npm', ['run', 'build', '--workspace', 'cli'], { cwd: repoRoot });
    tempDir = await mkdtemp(path.join(tmpdir(), 'sentinel-e2e-'));

    httpServer = http.createServer((_request, response) => {
      response.writeHead(200, {
        'content-type': 'text/plain',
        'strict-transport-security': 'max-age=31536000',
      });
      response.end('ok');
    });
    try {
      await new Promise<void>((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(8000, '127.0.0.1', () => {
          httpServer.off('error', reject);
          resolve();
        });
      });
    } catch {
      await new Promise<void>((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(8080, '127.0.0.1', () => {
          httpServer.off('error', reject);
          resolve();
        });
      });
    }
    httpPort = (httpServer.address() as AddressInfo).port;

    dnsServer = dgram.createSocket('udp4');
    dnsServer.on('message', (message, remote) => {
      const question = readQuestion(message);
      if (question === null) return;
      const header = Buffer.alloc(12);
      message.copy(header, 0, 0, 2);
      header.writeUInt16BE(0x8180, 2);
      header.writeUInt16BE(1, 4);
      header.writeUInt16BE(question.type === 1 ? 1 : 0, 6);
      const parts = [header, message.subarray(12, question.end)];
      if (question.type === 1) {
        parts.push(Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]));
      }
      dnsServer.send(Buffer.concat(parts), remote.port, remote.address);
    });
    await new Promise<void>((resolve) => dnsServer.bind(0, '127.0.0.1', resolve));
    dnsAddress = `127.0.0.1:${(dnsServer.address() as AddressInfo).port}`;
  }, 30_000);

  afterAll(async () => {
    await new Promise<void>((resolve) => httpServer?.close(() => resolve()));
    await new Promise<void>((resolve) => dnsServer?.close(() => resolve()));
    if (tempDir) await rm(tempDir, { recursive: true, force: true });
  });

  it('runs a real local HTTP/DNS scan and combines baseline, suppressions and config', () => {
    const baseline = path.join(tempDir, 'baseline.json');
    const suppressions = path.join(tempDir, 'suppressions.json');
    const config = path.join(tempDir, 'config.json');

    const initial = spawnSync(
      process.execPath,
      [
        cli,
        'scan',
        'localhost',
        '--allow-private',
        '--ports',
        String(httpPort),
        '--format',
        'table',
        '--json',
        baseline,
        '--dns-server',
        dnsAddress,
      ],
      { cwd: repoRoot, encoding: 'utf8', timeout: 30_000 },
    );
    expect(initial.status, `${initial.stderr}\nstdout:${initial.stdout}`).toBeLessThanOrEqual(1);
    expect(initial.stdout, `${initial.stderr}`).toContain('Sentinel scan');

    const validated = spawnSync(process.execPath, [cli, 'validate', baseline], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    expect(validated.status, validated.stderr).toBe(0);

    writeFileSync(
      suppressions,
      JSON.stringify({
        suppressions: [{ rule: 'TCP-001', reason: 'E2E test port' }],
      }),
    );
    writeFileSync(
      config,
      JSON.stringify({
        ports: String(httpPort),
        format: 'markdown',
        failOn: 'high',
        baseline,
        suppressions,
        dnsServer: dnsAddress,
      }),
    );

    const combined = spawnSync(
      process.execPath,
      [cli, 'scan', 'localhost', '--allow-private', '--config', config],
      { cwd: repoRoot, encoding: 'utf8', timeout: 30_000 },
    );
    expect(combined.status, combined.stderr).toBe(0);
    expect(combined.stdout).toContain('# Sentinel scan');

    const scopeFile = path.join(tempDir, 'scope.json');
    writeFileSync(scopeFile, JSON.stringify({ include: ['example.com'] }));
    const outOfScope = spawnSync(
      process.execPath,
      [cli, 'scan', 'localhost', '--allow-private', '--scope', scopeFile],
      { cwd: repoRoot, encoding: 'utf8', timeout: 10_000 },
    );
    expect(outOfScope.status, outOfScope.stderr).toBe(2);
    expect(outOfScope.stderr).toContain('target outside scope');
  }, 60_000);
});
