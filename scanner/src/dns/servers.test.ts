import dgram from 'node:dgram';
import { Resolver } from 'node:dns/promises';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resolveDns } from './resolve.js';
import { createResolver, parseDnsServers } from './servers.js';

describe('parseDnsServers', () => {
  it('accepts plain addresses and trims the spaces around them', () => {
    expect(parseDnsServers('1.1.1.1')).toEqual({ ok: true, servers: ['1.1.1.1'] });
    expect(parseDnsServers(' 1.1.1.1 , 8.8.8.8 ')).toEqual({
      ok: true,
      servers: ['1.1.1.1', '8.8.8.8'],
    });
  });

  it('accepts ports and IPv6 addresses', () => {
    expect(parseDnsServers('127.0.0.1:5353')).toEqual({ ok: true, servers: ['127.0.0.1:5353'] });
    expect(parseDnsServers('2606:4700:4700::1111').ok).toBe(true);
    expect(parseDnsServers('[2606:4700:4700::1111]:53').ok).toBe(true);
  });

  it('accepts four servers and rejects five', () => {
    expect(parseDnsServers('1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4').ok).toBe(true);
    expect(parseDnsServers('1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9')).toEqual({
      ok: false,
      error: 'use at most 4 DNS servers',
    });
  });

  it('rejects an empty list and empty entries', () => {
    for (const raw of ['', ' ', '1.1.1.1,', ',1.1.1.1', '1.1.1.1,,8.8.8.8']) {
      expect(parseDnsServers(raw)).toEqual({
        ok: false,
        error: 'DNS server list has an empty entry',
      });
    }
  });

  it('rejects names and other text that are not IP addresses', () => {
    for (const raw of ['dns.google', 'localhost', 'not-an-ip', '1.1.1.1;8.8.8.8', '999.1.1.1']) {
      const outcome = parseDnsServers(raw);
      expect(outcome.ok).toBe(false);
      expect(!outcome.ok && outcome.error).toContain('IP addresses');
    }
  });
});

describe('createResolver', () => {
  it('uses the given servers', () => {
    expect(createResolver(['1.1.1.1', '127.0.0.1:5353']).getServers()).toEqual([
      '1.1.1.1',
      '127.0.0.1:5353',
    ]);
  });

  it('uses the system servers when none are given', () => {
    expect(createResolver().getServers()).toEqual(new Resolver().getServers());
  });
});

describe('resolveDns against a real DNS server', () => {
  const queries: { name: string; type: number }[] = [];
  let socket: dgram.Socket;
  let server: string;

  /** Reads the first question of a DNS query: its name, its type and where it ends. */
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

  beforeAll(async () => {
    socket = dgram.createSocket('udp4');
    socket.on('message', (message, remote) => {
      const question = readQuestion(message);
      if (question === null) return;
      queries.push({ name: question.name, type: question.type });

      // A response with the same id and question. Type A gets one answer,
      // 192.0.2.1. Every other type gets an empty answer (no data).
      const isA = question.type === 1;
      const header = Buffer.alloc(12);
      message.copy(header, 0, 0, 2);
      header.writeUInt16BE(0x8180, 2);
      header.writeUInt16BE(1, 4);
      header.writeUInt16BE(isA ? 1 : 0, 6);
      const parts = [header, message.subarray(12, question.end)];
      if (isA) {
        parts.push(Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]));
      }
      socket.send(Buffer.concat(parts), remote.port, remote.address);
    });
    await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', resolve));
    server = `127.0.0.1:${(socket.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => socket.close(() => resolve()));
  });

  beforeEach(() => {
    queries.length = 0;
  });

  it('asks the chosen server for every record and reads its answers', async () => {
    const result = await resolveDns('scan-target.test', createResolver([server]));

    expect(result.a).toEqual({ ok: true, records: ['192.0.2.1'] });
    expect(result.mx).toMatchObject({ ok: false, error: { code: 'NODATA' } });
    expect(result.txt).toMatchObject({ ok: false, error: { code: 'NODATA' } });

    const asked = (name: string, type: number): boolean =>
      queries.some((query) => query.name === name && query.type === type);
    expect(asked('scan-target.test', 1)).toBe(true);
    expect(asked('scan-target.test', 15)).toBe(true);
    expect(asked('_dmarc.scan-target.test', 16)).toBe(true);
    expect(asked('_mta-sts.scan-target.test', 16)).toBe(true);
    expect(asked('_smtp._tls.scan-target.test', 16)).toBe(true);
  }, 20_000);

  it('sends the wildcard probe to the chosen server too', async () => {
    const result = await resolveDns('scan-target.test', createResolver([server]));

    expect(result.wildcard.name).toMatch(/^sentinel-[0-9a-f]{12}\.scan-target\.test$/);
    expect(queries.some((query) => query.name === result.wildcard.name && query.type === 1)).toBe(
      true,
    );
    // This server answers every A query, so the probe sees a wildcard.
    expect(result.wildcard.a).toEqual({ ok: true, records: ['192.0.2.1'] });
  }, 20_000);
});
