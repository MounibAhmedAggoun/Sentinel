import dgram from 'node:dgram';
import dnsPacket from 'dns-packet';
import { isIP } from 'node:net';

export interface DnssecDs {
  keyTag: number;
  algorithm: number;
  digestType: number;
  digest: string;
}

export interface DnssecDnskey {
  flags: number;
  protocol: number;
  algorithm: number;
  publicKey: string;
}

export interface DnssecObservation {
  ds: DnssecDs[];
  dnskey: DnssecDnskey[];
  authenticated: boolean;
}

function decodePacket(buffer: Buffer): dnsPacket.Packet | null {
  try {
    return dnsPacket.decode(buffer);
  } catch {
    return null;
  }
}

function query(
  server: string,
  port: number,
  hostname: string,
  type: 'DS' | 'DNSKEY',
  timeoutMs = 3000,
): Promise<dnsPacket.Packet> {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket(server.includes(':') ? 'udp6' : 'udp4');
    let settled = false;
    const finish = (err?: Error, packet?: dnsPacket.Packet) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.close();
      if (err !== undefined) reject(err);
      else if (packet !== undefined) resolve(packet);
      else reject(new Error('could not decode DNSSEC response'));
    };
    const timer = setTimeout(() => {
      finish(new Error('DNSSEC query timed out'));
    }, timeoutMs);
    socket.once('error', (error) => {
      finish(error);
    });
    socket.once('message', (message) => {
      const packet = decodePacket(message);
      if (packet === null) finish(new Error('could not decode DNSSEC response'));
      else finish(undefined, packet);
    });
    const message = dnsPacket.encode({
      type: 'query',
      id: Math.floor(Math.random() * 65536),
      flags: dnsPacket.RECURSION_DESIRED | dnsPacket.AUTHENTIC_DATA,
      questions: [{ type, name: hostname, class: 'IN' }],
    });
    socket.send(message, port, server, (err) => {
      if (err !== null) finish(err);
    });
  });
}

export async function resolveDnssec(
  hostname: string,
  servers: readonly string[] = [],
): Promise<DnssecObservation | null> {
  const candidates = servers.length > 0 ? servers : ['1.1.1.1'];
  for (const candidate of candidates) {
    let server = candidate;
    let port = 53;
    if (candidate.startsWith('[')) {
      const match = /^\[([^\]]+)\](?::(\d+))?$/.exec(candidate);
      if (match?.[1] !== undefined) {
        server = match[1];
        port = match[2] === undefined ? 53 : Number(match[2]);
      }
    } else if (isIP(candidate) === 0) {
      const match = /^(.+):(\d+)$/.exec(candidate);
      if (match?.[1] !== undefined && isIP(match[1]) !== 0) {
        server = match[1];
        port = Number(match[2]);
      }
    }
    if (server.startsWith('[') && server.endsWith(']')) server = server.slice(1, -1);
    if (isIP(server) === 0) continue;
    try {
      const [dsPacket, dnskeyPacket] = await Promise.all([
        query(server, port, hostname, 'DS'),
        query(server, port, hostname, 'DNSKEY'),
      ]);
      const ds = (dsPacket.answers ?? [])
        .filter((answer) => answer.type === 'DS')
        .map((answer) => {
          const data = answer.data as {
            keyTag: number;
            algorithm: number;
            digestType: number;
            digest: Buffer;
          };
          return {
            keyTag: data.keyTag,
            algorithm: data.algorithm,
            digestType: data.digestType,
            digest: data.digest.toString('hex'),
          };
        });
      const dnskey = (dnskeyPacket.answers ?? [])
        .filter((answer) => answer.type === 'DNSKEY')
        .map((answer) => {
          const data = answer.data as {
            flags: number;
            protocol?: number;
            algorithm: number;
            key: Buffer;
          };
          return {
            flags: data.flags,
            // dns-packet omits protocol on decode; RFC 4034 fixes DNSKEY protocol to 3.
            protocol: data.protocol ?? 3,
            algorithm: data.algorithm,
            publicKey: data.key.toString('base64'),
          };
        });
      return {
        ds,
        dnskey,
        authenticated:
          Boolean((dsPacket as dnsPacket.Packet & { flag_ad?: boolean }).flag_ad) ||
          Boolean((dnskeyPacket as dnsPacket.Packet & { flag_ad?: boolean }).flag_ad),
      };
    } catch {
      continue;
    }
  }
  return null;
}
