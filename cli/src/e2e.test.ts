import http from 'node:http';
import dgram from 'node:dgram';
import dnsPacket from 'dns-packet';
import { writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildReport, evaluate } from '@sentinel/scanner';
import { makeScan } from '../../scanner/src/findings/fixtures.js';

const execFileAsync = promisify(execFile);
const repoRoot = path.resolve(import.meta.dirname, '../..');
const cli = path.join(repoRoot, 'cli', 'dist', 'index.js');

function runCli(
  args: string[],
  timeoutMs = 30_000,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { cwd: repoRoot });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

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

  it('runs a real local HTTP/DNS scan and combines baseline, suppressions and config', async () => {
    const baseline = path.join(tempDir, 'baseline.json');
    const suppressions = path.join(tempDir, 'suppressions.json');
    const config = path.join(tempDir, 'config.json');

    const initial = await runCli([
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
    ]);
    expect(initial.status, `${initial.stderr}\nstdout:${initial.stdout}`).toBeLessThanOrEqual(1);
    expect(initial.stdout, `${initial.stderr}`).toContain('Sentinel scan');

    const validated = await runCli(['validate', baseline]);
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

    const combined = await runCli(['scan', 'localhost', '--allow-private', '--config', config]);
    expect(combined.status, combined.stderr).toBe(0);
    expect(combined.stdout).toContain('# Sentinel scan');

    const scopeFile = path.join(tempDir, 'scope.json');
    writeFileSync(scopeFile, JSON.stringify({ include: ['example.com'] }));
    const outOfScope = await runCli(
      ['scan', 'localhost', '--allow-private', '--scope', scopeFile],
      10_000,
    );
    expect(outOfScope.status, outOfScope.stderr).toBe(2);
    expect(outOfScope.stderr).toContain('target outside scope');
  }, 60_000);

  it('checks only in-scope CT hostnames in sentinel recon and reports dangling CNAMEs', async () => {
    const queriedNames: string[] = [];
    const reconDns = dgram.createSocket('udp4');
    reconDns.on('message', (message, remote) => {
      const query = dnsPacket.decode(message);
      const question = query.questions?.[0];
      if (question === undefined) return;
      queriedNames.push(question.name);
      const answers =
        question.name === 'stale.example.com' && question.type === 'CNAME'
          ? [
              {
                type: 'CNAME' as const,
                name: question.name,
                ttl: 60,
                class: 'IN' as const,
                data: 'abandoned.github.io',
              },
            ]
          : [];
      const flags =
        dnsPacket.RECURSION_AVAILABLE |
        (question.name === 'abandoned.github.io' ? 3 /* NXDOMAIN */ : 0);
      reconDns.send(
        dnsPacket.encode({
          type: 'response',
          id: query.id,
          flags,
          questions: query.questions,
          answers,
        }),
        remote.port,
        remote.address,
      );
    });
    await new Promise<void>((resolve) => reconDns.bind(0, '127.0.0.1', resolve));
    const reconDnsServer = `127.0.0.1:${(reconDns.address() as AddressInfo).port}`;

    try {
      const scopePath = path.join(tempDir, 'recon-scope.json');
      const reportPath = path.join(tempDir, 'recon-report.json');
      writeFileSync(
        scopePath,
        JSON.stringify({
          include: ['example.com', '*.example.com'],
          exclude: ['admin.example.com'],
        }),
      );
      const scan = makeScan({
        ct: {
          domain: 'example.com',
          source: 'crt.sh',
          names: ['*.example.com', 'stale.example.com', 'admin.example.com', 'other.example'],
          namesTruncated: false,
          certificates: 3,
          issuers: [],
          error: null,
        },
      });
      writeFileSync(
        reportPath,
        JSON.stringify(
          buildReport({
            scan,
            findings: evaluate(scan),
            startedAt: new Date('2026-10-01T10:00:00.000Z'),
            finishedAt: new Date('2026-10-01T10:00:01.000Z'),
            toolVersion: '0.3.0',
          }),
        ),
      );

      const result = await runCli([
        'recon',
        '--scope',
        scopePath,
        '--from-report',
        reportPath,
        '--dns-server',
        reconDnsServer,
        '--json',
      ]);

      expect(result.status, result.stderr).toBe(1);
      expect(queriedNames).toContain('stale.example.com');
      expect(queriedNames).not.toContain('admin.example.com');
      expect(queriedNames).not.toContain('other.example');
      const output = JSON.parse(result.stdout) as {
        checked: number;
        excluded: number;
        results: { hostname: string; matchedProviders: { target: string; provider: string }[] }[];
      };
      expect(output.checked).toBe(1);
      expect(output.excluded).toBe(2);
      expect(output.results[0]?.matchedProviders).toEqual([
        { target: 'abandoned.github.io', provider: 'GitHub Pages' },
      ]);
    } finally {
      await new Promise<void>((resolve) => reconDns.close(() => resolve()));
    }
  }, 30_000);
});
