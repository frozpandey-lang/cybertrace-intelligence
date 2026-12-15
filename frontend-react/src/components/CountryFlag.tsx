import React from 'react';
import { Globe, Shield } from 'lucide-react';
import {
  ISO_ALPHA2_NAMES,
  isoToRegionalFlagEmoji,
  normalizeVerifiedIso,
} from '../utils/isoCountries';

interface CountryFlagProps {
  iso?: string | null;
  countryName?: string | null;
  scope?: string | null;
  showCode?: boolean;
  showName?: boolean;
  size?: 'sm' | 'md' | 'lg';
}

/**
 * Automatic Country Flag System:
 * Renders flags strictly from verified GeoIP ISO 3166-1 alpha-2 results.
 * Provides deterministic vector/emoji rendering + graceful fallback for local/unverified locations.
 */
export const CountryFlag: React.FC<CountryFlagProps> = ({
  iso,
  countryName,
  scope,
  showCode = true,
  showName = false,
  size = 'sm',
}) => {
  const verifiedIso = normalizeVerifiedIso(iso);

  if (!verifiedIso) {
    const isLocal =
      scope && scope !== 'global' && scope !== 'unknown';
    const label = isLocal ? 'LOCAL' : 'UNVERIFIED';
    const title = isLocal
      ? `Non-routable ${scope} address scope (no GeoIP country)`
      : 'Country location unverified or pending GeoIP MMDB lookup';

    return (
      <span className={`ct-flag ct-flag--fallback ct-flag--${size}`} title={title}>
        {isLocal ? (
          <Shield size={size === 'lg' ? 16 : 13} aria-hidden="true" />
        ) : (
          <Globe size={size === 'lg' ? 16 : 13} aria-hidden="true" />
        )}
        <span className="ct-flag__code">{label}</span>
      </span>
    );
  }

  const emoji = isoToRegionalFlagEmoji(verifiedIso);
  const resolvedName = countryName || ISO_ALPHA2_NAMES[verifiedIso] || verifiedIso;
  // Deterministic hue derived from ISO letters for crisp visual accent border on Linux systems without color emoji fonts
  const hue = ((verifiedIso.charCodeAt(0) * 37 + verifiedIso.charCodeAt(1) * 17) % 360);

  return (
    <span
      className={`ct-flag ct-flag--verified ct-flag--${size}`}
      title={`${resolvedName} (${verifiedIso}) — Verified GeoIP`}
      style={{ '--flag-accent-hue': String(hue) } as React.CSSProperties}
    >
      <span className="ct-flag__glyph" role="img" aria-label={`Flag of ${resolvedName}`}>
        {emoji}
      </span>
      {showCode && <span className="ct-flag__code">{verifiedIso}</span>}
      {showName && <span className="ct-flag__name">{resolvedName}</span>}
    </span>
  );
};
