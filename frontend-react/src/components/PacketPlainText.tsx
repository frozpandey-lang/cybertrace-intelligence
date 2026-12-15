import React, { useState } from 'react';
import { Check, Copy, Cpu, Download } from 'lucide-react';
import type { DeviceProfile, PacketRecord } from '../types';

/** TCP flag letters as DShield records them, in header bit order. */
const FLAG_BITS: Array<[string, string, string]> = [
  ['C', 'CWR', 'congestion window reduced'],
  ['E', 'ECE', 'ECN echo'],
  ['U', 'URG', 'urgent pointer valid'],
  ['A', 'ACK', 'acknowledges data'],
  ['P', 'PSH', 'push data to the application'],
  ['R', 'RST', 'reset the connection'],
  ['S', 'SYN', 'open a connection'],
  ['F', 'FIN', 'close the connection'],
];

const PROTO_NUMBER: Record<string, string> = { TCP: '6', UDP: '17', ICMP: '1', ICMPv6: '58' };

export const decodeFlags = (flags: string | null) => {
  const f = (flags || '').toUpperCase();
  return FLAG_BITS.map(([letter, name]) => `${name}=${f.includes(letter) ? 1 : 0}`).join(' ');
};

const sourcePortNote = (port: number | null) => {
  if (port == null) return 'not recorded';
  if (port < 1024) return 'privileged port (<1024): usually a crafted packet from a raw-socket scanner, not a normal client';
  if (port >= 49152) return 'ephemeral range shared by Windows, macOS and modern Linux defaults (49152–65535)';
  if (port >= 32768 && port <= 60999) return 'Linux default ephemeral range (32768–60999)';
  if (port <= 5000) return 'legacy ephemeral range (1024–5000) of Windows XP/2003 and older BSD stacks, or set explicitly by the program';
  return 'registered range (5001–32767): outside common OS defaults, so likely set explicitly by the sending program';
};

const pad = (k: string) => k.padEnd(19, ' ');

/** One tcpdump-style line per packet. */
export const packetLine = (ip: string, p: PacketRecord) => {
  const c = p.classification;
  return [
    p.timestamp,
    p.protocol.padEnd(5, ' '),
    `${ip}:${p.source_port ?? '?'} > sensor:${p.target_port ?? '?'}`,
    p.protocol === 'TCP' ? `[${p.flags || '.'}]` : '',
    p.service ? `(${p.service})` : '',
    c ? `— ${c.scan_type}; ${c.intent} [${c.severity}]` : '',
  ]
    .filter(Boolean)
    .join(' ');
};

export const deviceText = (d: DeviceProfile | null): string[] => {
  if (!d) return [`${pad('Sending device')}: not looked up (private address or lookup disabled)`];
  if (d.error) return [`${pad('Sending device')}: lookup failed — ${d.error}`];
  if (!d.found) return [`${pad('Sending device')}: Shodan InternetDB has no scan record for this IP`];
  return [
    `${pad('Device OS')}: ${d.os ? `${d.os} (${d.os_basis === 'scan_cpe' ? 'identified by Shodan scan' : 'inferred from software it runs'})` : 'not identified by Shodan scans'}`,
    `${pad('Device type')}: ${d.device_type || 'not determined'}`,
    `${pad('Open ports')}: ${d.open_ports.join(', ') || 'none seen'}`,
    `${pad('Software')}: ${d.software.join(', ') || 'none identified'}`,
    `${pad('Hostnames')}: ${d.hostnames.join(', ') || 'none'}`,
    `${pad('Tags')}: ${d.tags.join(', ') || 'none'}`,
    `${pad('Known CVEs')}: ${d.vulns.length ? `${d.vulns.length} — ${d.vulns.join(', ')}` : 'none listed'}`,
  ];
};

/** Every field known about one packet, as plain text. */
export const packetDetailText = (ip: string, p: PacketRecord, all: PacketRecord[], device: DeviceProfile | null) => {
  const index = all.indexOf(p);
  const samePort = all.filter((x) => x.target_port === p.target_port && x.protocol === p.protocol);
  const sameSrc = p.source_port != null ? all.filter((x) => x.source_port === p.source_port).length : 0;
  const c = p.classification;
  const lines = [
    `PACKET ${index + 1} of ${all.length} (newest first) from ${ip}`,
    '='.repeat(60),
    `${pad('Captured (UTC)')}: ${p.timestamp || 'not recorded'}`,
    `${pad('Logged by')}: a SANS ISC / DShield sensor (firewall or honeypot)`,
    `${pad('Protocol')}: ${p.protocol}${PROTO_NUMBER[p.protocol] ? ` (IP protocol ${PROTO_NUMBER[p.protocol]})` : ''}`,
    `${pad('Source')}: ${ip} port ${p.source_port ?? '?'}`,
    `${pad('Source port')}: ${sourcePortNote(p.source_port)}`,
    `${pad('Destination')}: sensor (address withheld by DShield) port ${p.target_port ?? '?'}`,
    `${pad('Targeted service')}: ${p.service || (p.target_port != null ? `unregistered / uncommon port ${p.target_port}` : 'not recorded')}`,
  ];
  if (p.protocol === 'TCP') {
    lines.push(
      `${pad('TCP flags')}: ${p.flags || '(none: NULL packet)'}`,
      `${pad('Flag bits')}: ${decodeFlags(p.flags)}`,
      `${pad('Flags mean')}: ${p.flags_meaning || '—'}`,
    );
  }
  lines.push(
    '',
    'CLASSIFICATION (heuristic: protocol + flags + target port)',
    '-'.repeat(60),
    `${pad('Scan type')}: ${c?.scan_type || '—'}`,
    `${pad('What it was after')}: ${c?.intent || '—'}`,
    `${pad('Severity')}: ${c?.severity || '—'}`,
    '',
    'CONTEXT IN THIS LOG',
    '-'.repeat(60),
    `${pad('Same service')}: ${samePort.length} packet(s) to ${p.target_port ?? '?'}/${p.protocol}, ${samePort.length ? `${samePort[samePort.length - 1].timestamp} → ${samePort[0].timestamp}` : ''}`,
    `${pad('Same source port')}: ${sameSrc} packet(s)${sameSrc > 3 ? ' — one fixed source port across many probes is typical of stateless scanners (masscan, ZMap)' : ''}`,
    '',
    'SENDING DEVICE (Shodan InternetDB)',
    '-'.repeat(60),
    ...deviceText(device),
    '',
    'NOT PUBLISHED BY DSHIELD',
    '-'.repeat(60),
    'Payload bytes, packet size, TTL, TCP window, IP ID, sequence numbers and the',
    'victim address are not in the DShield record, so they cannot be shown here.',
    'A feed listing is evidence, not proof of active malice.',
  );
  return lines.join('\n');
};

export const CopyButtons: React.FC<{ text: string; filename: string }> = ({ text, filename }) => {
  const [copied, setCopied] = useState(false);
  return (
    <div className="ct-btn-row">
      <button
        type="button"
        className="ct-btn ct-btn--sm"
        onClick={() =>
          navigator.clipboard?.writeText(text).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          })
        }
      >
        {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? 'Copied' : 'Copy'}
      </button>
      <button
        type="button"
        className="ct-btn ct-btn--sm"
        onClick={() => {
          const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
          const a = document.createElement('a');
          a.href = url;
          a.download = filename;
          a.click();
          URL.revokeObjectURL(url);
        }}
      >
        <Download size={13} /> .txt
      </button>
    </div>
  );
};

export const DeviceCard: React.FC<{ device: DeviceProfile | null }> = ({ device: d }) => {
  if (!d) return null;
  return (
    <section className="ct-card">
      <h3>
        <Cpu size={15} /> Sending device
      </h3>
      {d.error ? (
        <p className="ct-text-sm ct-c-warn">{d.error}</p>
      ) : !d.found ? (
        <p className="ct-muted ct-text-sm">Shodan InternetDB has no scan record for this IP, so its OS and software are unknown.</p>
      ) : (
        <dl className="ct-desc-grid">
          <div>
            <dt>Operating system</dt>
            <dd>
              {d.os ? <strong>{d.os}</strong> : <span className="ct-muted">not identified by scans</span>}
              {d.os && <span className="ct-muted ct-text-xs"> · {d.os_basis === 'scan_cpe' ? 'identified by Shodan scan' : 'inferred from software'}</span>}
            </dd>
          </div>
          <div>
            <dt>Device type</dt>
            <dd>{d.device_type || <span className="ct-muted">not determined</span>}</dd>
          </div>
          <div>
            <dt>Open ports</dt>
            <dd className="ct-mono ct-text-xs">{d.open_ports.join(', ') || '—'}</dd>
          </div>
          <div>
            <dt>Software</dt>
            <dd className="ct-text-xs">{d.software.join(', ') || '—'}</dd>
          </div>
          <div>
            <dt>Hostnames</dt>
            <dd className="ct-text-xs">{d.hostnames.join(', ') || '—'}</dd>
          </div>
          <div>
            <dt>Tags</dt>
            <dd className="ct-text-xs">{d.tags.join(', ') || '—'}</dd>
          </div>
          <div>
            <dt>Known CVEs ({d.vulns.length})</dt>
            <dd className="ct-text-xs">
              {d.vulns.length
                ? d.vulns.map((v) => (
                    <a key={v} className="ct-link" href={`https://nvd.nist.gov/vuln/detail/${v}`} target="_blank" rel="noreferrer noopener" style={{ marginInlineEnd: 6 }}>
                      {v}
                    </a>
                  ))
                : '—'}
            </dd>
          </div>
        </dl>
      )}
      <p className="ct-text-xs ct-muted">{d.source}. Shows what the device exposes to scanners; it may differ from the program that sent the packets.</p>
    </section>
  );
};
