import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownUp,
  ArrowUp,
  ArrowDown,
  Calendar,
  Inbox,
  Loader2,
  X,
} from 'lucide-react';
import type { TimeFilterState, TimeRangePreset } from '../types';

const PRESETS: Array<{ id: TimeRangePreset; label: string }> = [
  { id: '15m', label: 'Last 15m' },
  { id: '1h', label: 'Last 1h' },
  { id: '24h', label: 'Last 24h' },
  { id: '7d', label: 'Last 7d' },
  { id: '30d', label: 'Last 30d' },
  { id: 'custom', label: 'Custom' },
];

export const TimeRangeBar: React.FC<{
  value: TimeFilterState;
  onChange: (next: TimeFilterState) => void;
}> = ({ value, onChange }) => {
  return (
    <div className="ct-timebar" role="group" aria-label="Time range filter">
      <Calendar size={14} className="ct-muted" aria-hidden="true" />
      <div className="ct-timebar__pills">
        {PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            className={`ct-pill-btn ${value.range === p.id ? 'is-active' : ''}`}
            aria-pressed={value.range === p.id}
            onClick={() => onChange({ ...value, range: p.id })}
          >
            {p.label}
          </button>
        ))}
      </div>
      {value.range === 'custom' && (
        <div className="ct-timebar__custom">
          <input
            type="datetime-local"
            aria-label="Start date and time"
            className="ct-input ct-input--sm"
            value={value.since || ''}
            onChange={(e) => onChange({ ...value, since: e.target.value })}
          />
          <span className="ct-muted">to</span>
          <input
            type="datetime-local"
            aria-label="End date and time"
            className="ct-input ct-input--sm"
            value={value.until || ''}
            onChange={(e) => onChange({ ...value, until: e.target.value })}
          />
        </div>
      )}
    </div>
  );
};

/**
 * Native <dialog> modal following Modern Web Guidance:
 * - Opened via showModal() with closedby="any"
 * - No redundant role="dialog" or aria-modal
 * - Coordinate-bounded backdrop light-dismiss fallback when native closedBy is unavailable
 */
export const ModalDialog: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  wide?: boolean;
  children: React.ReactNode;
}> = ({ open, onClose, title, wide = false, children }) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;

    const handleClose = () => {
      dlg.returnValue = '';
      onClose();
    };
    dlg.addEventListener('close', handleClose);

    // Fallback for browsers without native HTMLDialogElement.prototype.closedBy
    let cleanupBackdrop: (() => void) | undefined;
    if (typeof HTMLDialogElement !== 'undefined' && !('closedBy' in HTMLDialogElement.prototype)) {
      const handleBackdropClick = (event: MouseEvent) => {
        if (event.target !== dlg) return;
        const rect = dlg.getBoundingClientRect();
        const inside =
          rect.top <= event.clientY &&
          event.clientY <= rect.top + rect.height &&
          rect.left <= event.clientX &&
          event.clientX <= rect.left + rect.width;
        if (!inside) {
          dlg.close();
        }
      };
      dlg.addEventListener('click', handleBackdropClick);
      cleanupBackdrop = () => dlg.removeEventListener('click', handleBackdropClick);
    }

    return () => {
      dlg.removeEventListener('close', handleClose);
      cleanupBackdrop?.();
    };
  }, [onClose]);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className={`ct-dialog ${wide ? 'ct-dialog--wide' : ''}`}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div className="ct-dialog__header">
        <h1 id={titleId} className="ct-dialog__title">
          {title}
        </h1>
        <button
          type="button"
          className="ct-icon-btn"
          aria-label="Close dialog"
          onClick={() => dialogRef.current?.close()}
        >
          <X size={18} aria-hidden="true" />
        </button>
      </div>
      <div className="ct-dialog__body">{children}</div>
    </dialog>
  );
};

export interface SortColumn<T> {
  key: string;
  header: string;
  sortable?: boolean;
  type?: 'text' | 'number';
  getValue?: (row: T) => string | number;
  render: (row: T) => React.ReactNode;
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  emptyTitle = 'No intelligence records matched',
  emptyDescription = 'Synchronize datasets or adjust filters to inspect matching records.',
  onRowClick,
  rowClassName,
  selectedKey,
}: {
  caption: string;
  columns: Array<SortColumn<T>>;
  rows: T[];
  rowKey: (row: T) => string;
  emptyTitle?: string;
  emptyDescription?: string;
  /** Opens row details; the row is also reachable with Enter/Space. */
  onRowClick?: (row: T) => void;
  rowClassName?: (row: T) => string | undefined;
  selectedKey?: string | null;
}) {
  const captionId = useId();
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<'ascending' | 'descending'>('descending');

  const sortedRows = useMemo(() => {
    if (!sortKey) return rows;
    const col = columns.find((c) => c.key === sortKey);
    if (!col || !col.getValue) return rows;
    const factor = sortDir === 'ascending' ? 1 : -1;
    const copy = [...rows];
    copy.sort((a, b) => {
      const va = col.getValue!(a);
      const vb = col.getValue!(b);
      if (col.type === 'number') {
        return factor * (Number(va) - Number(vb));
      }
      return factor * collator.compare(String(va), String(vb));
    });
    return copy;
  }, [rows, sortKey, sortDir, columns]);

  const handleSort = (col: SortColumn<T>) => {
    if (sortKey === col.key) {
      setSortDir((prev) => (prev === 'ascending' ? 'descending' : 'ascending'));
    } else {
      setSortKey(col.key);
      setSortDir('descending');
    }
  };

  if (rows.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  }

  const activeCol = columns.find((c) => c.key === sortKey);

  return (
    <div className="ct-table-region">
      <div className="ct-sr-only" role="status">
        {activeCol
          ? `Sorted by ${activeCol.header}, ${sortDir}, ${sortedRows.length} rows`
          : `${sortedRows.length} rows`}
      </div>
      <div
        tabIndex={0}
        role="region"
        aria-labelledby={captionId}
        className="table-wrapper"
      >
        <table className="ct-table">
          <caption id={captionId} className="ct-sr-only">
            {caption}
          </caption>
          <thead>
            <tr>
              {columns.map((col) => {
                const isSorted = sortKey === col.key;
                return (
                  <th
                    key={col.key}
                    scope="col"
                    {...(isSorted ? { 'aria-sort': sortDir } : {})}
                  >
                    {col.sortable && col.getValue ? (
                      <button
                        type="button"
                        className="ct-sort-btn"
                        aria-description="Sortable"
                        onClick={() => handleSort(col)}
                      >
                        <span>{col.header}</span>
                        {isSorted ? (
                          sortDir === 'ascending' ? (
                            <ArrowUp size={13} aria-hidden="true" />
                          ) : (
                            <ArrowDown size={13} aria-hidden="true" />
                          )
                        ) : (
                          <ArrowDownUp size={13} className="ct-sort-idle" aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      col.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {sortedRows.map((row) => (
              <tr
                key={rowKey(row)}
                className={[
                  rowClassName?.(row),
                  onRowClick ? 'is-clickable' : undefined,
                  selectedKey && selectedKey === rowKey(row) ? 'is-selected' : undefined,
                ]
                  .filter(Boolean)
                  .join(' ') || undefined}
                {...(onRowClick
                  ? {
                      tabIndex: 0,
                      onClick: (e: React.MouseEvent) => {
                        if ((e.target as HTMLElement).closest('button, a')) return;
                        onRowClick(row);
                      },
                      onKeyDown: (e: React.KeyboardEvent) => {
                        if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) {
                          e.preventDefault();
                          onRowClick(row);
                        }
                      },
                    }
                  : {})}
              >
                {columns.map((col) => (
                  <td key={col.key}>{col.render(row)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/**
 * Nuanced Reputation Badge:
 * Strictly distinguishes unknown, local_scope, observed_no_indicators, allowlisted,
 * suspicious, feed_matched, and confirmed_blocklisted.
 */
export const ReputationBadge: React.FC<{ status: string }> = ({ status }) => {
  const meta: Record<string, { label: string; cls: string }> = {
    unknown: { label: 'Unknown (Unverified)', cls: 'ct-badge--neutral' },
    local_scope: { label: 'Local RFC Scope', cls: 'ct-badge--neutral' },
    observed_no_indicators: { label: 'No Known Indicators', cls: 'ct-badge--ok' },
    allowlisted: { label: 'Allowlisted', cls: 'ct-badge--info' },
    suspicious: { label: 'Suspicious', cls: 'ct-badge--warn' },
    feed_matched: { label: 'Feed Matched (Reported)', cls: 'ct-badge--high' },
    confirmed_blocklisted: { label: 'Confirmed Blocklisted', cls: 'ct-badge--crit' },
  };
  const info = meta[status] || { label: status, cls: 'ct-badge--neutral' };
  return <span className={`ct-badge ${info.cls}`}>{info.label}</span>;
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const s = severity.toLowerCase();
  const cls =
    s === 'critical'
      ? 'ct-badge--crit'
      : s === 'high'
        ? 'ct-badge--high'
        : s === 'medium'
          ? 'ct-badge--warn'
          : 'ct-badge--info';
  return <span className={`ct-badge ${cls}`}>{severity.toUpperCase()}</span>;
};

export const RiskMeter: React.FC<{ score: number }> = ({ score }) => {
  const tone =
    score >= 80
      ? 'var(--ct-crit)'
      : score >= 55
        ? 'var(--ct-high)'
        : score >= 25
          ? 'var(--ct-warn)'
          : 'var(--ct-ok)';
  return (
    <div className="ct-risk" title={`Composite Risk Score: ${score}/100`}>
      <div className="ct-risk__bar">
        <div
          className="ct-risk__fill"
          style={{ width: `${Math.min(100, Math.max(0, score))}%`, background: tone }}
        />
      </div>
      <span className="ct-risk__num" style={{ color: tone }}>
        {score}
      </span>
    </div>
  );
};

export const LoadingState: React.FC<{ label?: string }> = ({
  label = 'Synchronizing telemetry...',
}) => (
  <div className="ct-state-box" role="status">
    <Loader2 size={24} className="ct-spin" aria-hidden="true" />
    <span>{label}</span>
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="ct-state-box ct-state-box--empty">
    <Inbox size={28} className="ct-muted" aria-hidden="true" />
    <h3>{title}</h3>
    <p>{description}</p>
    {action && <div className="ct-mt-sm">{action}</div>}
  </div>
);

export const ErrorBanner: React.FC<{ message: string; onRetry?: () => void }> = ({
  message,
  onRetry,
}) => (
  <div className="ct-error-banner" role="alert">
    <AlertTriangle size={18} aria-hidden="true" />
    <span>{message}</span>
    {onRetry && (
      <button type="button" className="ct-btn ct-btn--sm" onClick={onRetry}>
        Retry
      </button>
    )}
  </div>
);
