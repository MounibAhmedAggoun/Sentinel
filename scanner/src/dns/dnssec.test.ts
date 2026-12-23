import dgram from 'node:dgram';
import dnsPacket from 'dns-packet';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { resolveDnssec } from './dnssec.js';

describe('resolveDnssec', () => {
  let socket: dgram.Socket;
  let server: string;

  beforeAll(async () => {
    socket = dgram.createSocket('udp4');
    socket.on('message', (message, remote) => {
      const query = dnsPacket.decode(message);
      const question = query.questions?.[0];
      if (question === undefined) return;
      const answer =
        question.type === 'DS'
          ? {
              type: 'DS' as const,
              name: question.name,
              ttl: 300,
              class: 'IN' as const,
              data: {
                keyTag: 12345,
                algorithm: 13,
                digestType: 2,
                digest: Buffer.from('aa', 'hex'),
              },
            }
          : {
              type: 'DNSKEY' as const,
              name: question.name,
              ttl: 300,
              class: 'IN' as const,
              data: { flags: 257, protocol: 3, algorithm: 13, key: Buffer.from('key') },
            };
      socket.send(
        dnsPacket.encode({
          type: 'response',
          id: query.id,
          flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.AUTHENTIC_DATA,
          questions: query.questions,
          answers: [answer],
        }),
        remote.port,
        remote.address,
      );
    });
    await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', resolve));
    server = `127.0.0.1:${(socket.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => socket.close(() => resolve()));
  });

  it('observes DS and DNSKEY records from a real UDP DNS server', async () => {
    const result = await resolveDnssec('example.com', [server]);

    expect(result?.ds).toEqual([
      expect.objectContaining({ keyTag: 12345, algorithm: 13, digestType: 2 }),
    ]);
    expect(result?.dnskey).toEqual([
      expect.objectContaining({ flags: 257, protocol: 3, algorithm: 13 }),
    ]);
    expect(result?.authenticated).toBe(true);
  }, 10_000);

  it('returns null when no valid server address is provided', async () => {
    const result = await resolveDnssec('example.com', ['not-an-ip']);
    expect(result).toBeNull();
  });
});
