import dgram from 'node:dgram';
import dnsPacket from 'dns-packet';
import { execFile, spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildReport, evaluate } from '@sentinel/scanner';
import { makeScan } from '../../scanner/src/findings/fixtures.js';

const execFileAsync = promisify(execFile);
const repoRoot = path.resolve(import.meta.dirname, '../..');
const cli = path.join(repoRoot, 'cli', 'dist', 'index.js');

function runCli(
  args: string[],
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { cwd: repoRoot });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

describe('sentinel recon command', () => {
  let tempDir: string;
  let socket: dgram.Socket;
  let dnsServer: string;
  const queriedNames: string[] = [];

  beforeAll(async () => {
    await execFileAsync('npm', ['run', 'build', '--workspace', 'cli'], { cwd: repoRoot });
    tempDir = await mkdtemp(path.join(tmpdir(), 'sentinel-recon-'));
    socket = dgram.createSocket('udp4');
    socket.on('message', (message, remote) => {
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
      socket.send(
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
    await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', resolve));
    dnsServer = `127.0.0.1:${(socket.address() as AddressInfo).port}`;
  }, 30_000);

  afterAll(async () => {
    await new Promise<void>((resolve) => socket?.close(() => resolve()));
    if (tempDir) await rm(tempDir, { recursive: true, force: true });
  });

  it('checks only in-scope CT hostnames and reports dangling provider CNAMEs', async () => {
    const scopePath = path.join(tempDir, 'scope.json');
    const reportPath = path.join(tempDir, 'report.json');
    await writeFile(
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
    const report = buildReport({
      scan,
      findings: evaluate(scan),
      startedAt: new Date('2026-10-01T10:00:00.000Z'),
      finishedAt: new Date('2026-10-01T10:00:01.000Z'),
      toolVersion: '0.3.0',
    });
    await writeFile(reportPath, JSON.stringify(report));

    const result = await runCli([
      'recon',
      '--scope',
      scopePath,
      '--from-report',
      reportPath,
      '--dns-server',
      dnsServer,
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
  });
});
