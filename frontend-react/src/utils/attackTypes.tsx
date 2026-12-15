import React from 'react';

/** Attack types the Rust core derives from real evidence (see `ATTACK_TYPES` in global_live.rs). */
export const ATTACK_TYPE_META: Record<string, { label: string; short: string; color: string }> = {
  ddos: { label: 'DDoS (flood backscatter / amplification)', short: 'DDoS', color: '#ef4444' },
  malware: { label: 'Malware / botnet C2', short: 'Malware / C2', color: '#a855f7' },
  bruteforce: { label: 'Brute force (SSH, FTP, IMAP, SIP, logins)', short: 'Brute force', color: '#f97316' },
  web: { label: 'Web attack (exploits, bad bots)', short: 'Web attack', color: '#eab308' },
  mail: { label: 'Mail abuse (SMTP brute force, spam)', short: 'Mail abuse', color: '#38bdf8' },
  bot: { label: 'Spam / IRC bot', short: 'Spam bot', color: '#14b8a6' },
  scan: { label: 'Port scan / recon', short: 'Scan', color: '#94a3b8' },
};
export const ATTACK_TYPE_ORDER = ['ddos', 'malware', 'bruteforce', 'web', 'mail', 'bot', 'scan'];

/** blocklist.de service list → readable name. */
export const SERVICE_LABEL: Record<string, string> = {
  ssh: 'SSH',
  bruteforcelogin: 'Web login',
  ftp: 'FTP',
  imap: 'IMAP/POP3',
  sip: 'SIP/VoIP',
  mail: 'Mail/SMTP',
  apache: 'Apache/web',
  bots: 'Bots',
};

export const typeColor = (t: string | undefined) => (t && ATTACK_TYPE_META[t]?.color) || '#f43f5e';

export const AttackTypeTags: React.FC<{ types?: string[]; services?: string[] }> = ({ types, services }) => {
  if (!types?.length && !services?.length) return <span className="ct-muted ct-text-xs">—</span>;
  return (
    <div className="ct-tag-row">
      {(types || []).map((t) => (
        <span key={t} className="ct-atype-tag" style={{ borderColor: typeColor(t), color: typeColor(t) }} title={ATTACK_TYPE_META[t]?.label || t}>
          {ATTACK_TYPE_META[t]?.short || t}
        </span>
      ))}
      {(services || []).map((s) => (
        <span key={`s-${s}`} className="ct-tag" title={`On blocklist.de ${s}.txt (last 48 h)`}>
          {SERVICE_LABEL[s] || s}
        </span>
      ))}
    </div>
  );
};

/** Accessible toggle chips: "All" + one per attack type, with optional counts. */
export const AttackTypeFilter: React.FC<{
  value: string;
  onChange: (v: string) => void;
  counts?: Record<string, number | undefined>;
  label?: string;
}> = ({ value, onChange, counts, label = 'Filter by attack type' }) => (
  <div className="ct-atype-filter" role="group" aria-label={label}>
    <button type="button" className={`ct-atype-chip ${value === '' ? 'is-active' : ''}`} aria-pressed={value === ''} onClick={() => onChange('')}>
      All attacks
    </button>
    {ATTACK_TYPE_ORDER.map((t) => (
      <button
        key={t}
        type="button"
        className={`ct-atype-chip ${value === t ? 'is-active' : ''}`}
        aria-pressed={value === t}
        style={{ ['--chip' as string]: typeColor(t) }}
        title={ATTACK_TYPE_META[t].label}
        onClick={() => onChange(value === t ? '' : t)}
      >
        <i aria-hidden="true" />
        {ATTACK_TYPE_META[t].short}
        {counts?.[t] != null && <span className="ct-atype-chip__n">{counts[t]!.toLocaleString()}</span>}
      </button>
    ))}
  </div>
);
