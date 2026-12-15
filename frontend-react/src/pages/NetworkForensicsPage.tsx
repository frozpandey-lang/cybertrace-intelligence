import React, { useState } from 'react';
import { FileArchive, Globe2, Laptop, Radio, History } from 'lucide-react';
import type { TimeFilterState, UserAccount } from '../types';
import { TimeRangeBar } from '../components/UiPrimitives';
import { ProvenanceLegend } from './forensics/shared';
import { ThisPcTab } from './forensics/ThisPcTab';
import { WorldTab } from './forensics/WorldTab';
import { PcapTab } from './forensics/PcapTab';

type ForensicsTab = 'this-pc' | 'world' | 'pcap';

/**
 * Network Forensics: This PC (everything this host sent and received), World (per-country view of
 * observed traffic + verified third-party datasets), and offline PCAP import.
 */
export const NetworkForensicsPage: React.FC<{
  timeFilter: TimeFilterState;
  onTimeFilterChange: (tf: TimeFilterState) => void;
  onInvestigateIp: (ip: string) => void;
  currentUser: UserAccount | null;
}> = ({ timeFilter, onTimeFilterChange, onInvestigateIp, currentUser }) => {
  const [tab, setTab] = useState<ForensicsTab>('this-pc');
  const [live, setLive] = useState(true);

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Network Forensics</h2>
          <p className="ct-muted">
            What this host sent and received, what is known about each country's IPs, and offline PCAP analysis. Nothing is
            invented: every figure is observed, estimated or third-party, and labelled as such.
          </p>
        </div>
        {tab !== 'pcap' && (
          <div className="ct-header-controls">
            <div className="ct-segmented" role="tablist" aria-label="Monitoring mode">
              <button type="button" role="tab" aria-selected={live} className={live ? 'is-active' : ''} onClick={() => setLive(true)}>
                <Radio size={13} className={live ? 'ct-pulse' : ''} /> Live
              </button>
              <button type="button" role="tab" aria-selected={!live} className={!live ? 'is-active' : ''} onClick={() => setLive(false)}>
                <History size={13} /> Historical
              </button>
            </div>
            {!live && <TimeRangeBar value={timeFilter} onChange={onTimeFilterChange} />}
            {live && <span className="ct-text-xs ct-muted">{tab === 'this-pc' ? 'last 15 min · refresh 5 s' : 'last 1 h · refresh 15 s'}</span>}
          </div>
        )}
      </div>

      <div className="ct-segmented ct-segmented--lg ct-mb-sm" role="tablist" aria-label="Forensics scope">
        <button type="button" role="tab" aria-selected={tab === 'this-pc'} className={tab === 'this-pc' ? 'is-active' : ''} onClick={() => setTab('this-pc')}>
          <Laptop size={15} /> This PC
        </button>
        <button type="button" role="tab" aria-selected={tab === 'world'} className={tab === 'world' ? 'is-active' : ''} onClick={() => setTab('world')}>
          <Globe2 size={15} /> World
        </button>
        <button type="button" role="tab" aria-selected={tab === 'pcap'} className={tab === 'pcap' ? 'is-active' : ''} onClick={() => setTab('pcap')}>
          <FileArchive size={15} /> PCAP Import
        </button>
      </div>
      <ProvenanceLegend />

      {tab === 'this-pc' && <ThisPcTab timeFilter={timeFilter} live={live} onInvestigateIp={onInvestigateIp} />}
      {tab === 'world' && <WorldTab timeFilter={timeFilter} live={live} onInvestigateIp={onInvestigateIp} />}
      {tab === 'pcap' && <PcapTab currentUser={currentUser} onInvestigateIp={onInvestigateIp} />}
    </div>
  );
};
