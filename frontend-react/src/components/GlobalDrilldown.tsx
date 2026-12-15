import React, { useMemo, useState } from 'react';
import { AsnProfileModal } from './AsnProfileModal';
import { CountryLiveModal } from './CountryLiveModal';
import { IpJourneyModal } from './IpJourneyModal';

/**
 * Worldwide drill-down panels shared by every page: country → every IP → its packets,
 * and any network (AS) → every route and IP. Later-opened panels stack on top.
 */
export function useGlobalDrilldown(onInvestigateIp: (ip: string) => void) {
  const [iso, setIso] = useState<string | null>(null);
  const [ip, setIp] = useState<string | null>(null);
  const [asn, setAsn] = useState<number | null>(null);

  const modals = useMemo(
    () => (
      <>
        <CountryLiveModal iso={iso} onClose={() => setIso(null)} onOpenIp={setIp} onOpenAsn={setAsn} />
        <AsnProfileModal key={`asn-${asn ?? 0}`} asn={asn} onClose={() => setAsn(null)} onOpenIp={setIp} onOpenAsn={setAsn} />
        <IpJourneyModal key={`ip-${ip ?? ''}`} ip={ip} onClose={() => setIp(null)} onInvestigateIp={onInvestigateIp} onOpenAsn={setAsn} />
      </>
    ),
    [iso, ip, asn, onInvestigateIp],
  );

  return { openCountry: setIso, openIp: setIp, openAsn: setAsn, modals } as const;
}

export const DrilldownHint: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <p className="ct-text-xs ct-muted ct-map-hint">{children}</p>
);
