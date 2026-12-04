'use client';

import React from 'react';
import {
  Globe,
  Radio,
  AlertOctagon,
  CheckCircle,
  Filter,
  Bot,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { AnalysisResponse } from '@/types';

interface TrafficAnalyticsProps {
  analysis: AnalysisResponse | null;
  activeCrossFilter?: string;
  onCrossFilter: (query: string) => void;
  onQuickBlockDomain: (domain: string) => void;
  onQuickUnblockDomain: (domain: string) => void;
  onQuickBlockApp: (app: string) => void;
  onQuickUnblockApp: (app: string) => void;
  onInvestigateThreat?: (prompt: string) => void;
}

export const TrafficAnalytics: React.FC<TrafficAnalyticsProps> = ({
  analysis,
  activeCrossFilter,
  onCrossFilter,
  onQuickBlockDomain,
  onQuickUnblockDomain,
  onQuickBlockApp,
  onQuickUnblockApp,
  onInvestigateThreat,
}) => {
  if (!analysis) return null;

  const { applications, detected_snis, threat_indicators, threat_score } = analysis;

  const getSeverityBadge = (sev: string) => {
    switch (sev.toLowerCase()) {
      case 'critical':
      case 'high':
        return 'border-danger/30 bg-danger-soft text-danger';
      case 'medium':
        return 'border-warning/30 bg-warning-soft text-warning';
      case 'low':
        return 'border-signal/30 bg-signal-soft text-signal';
      default:
        return 'border-line bg-surface-raised text-ink-muted';
    }
  };

  const isDomainBlocked = (domain: string) =>
    analysis.active_rules.some(
      (r) =>
        r.enabled &&
        r.type === 'domain' &&
        (domain.toLowerCase().includes(r.value.toLowerCase()) ||
          (r.value.startsWith('*.') && domain.toLowerCase().endsWith(r.value.slice(1).toLowerCase())))
    );

  const isAppBlocked = (app: string) =>
    analysis.active_rules.some(
      (r) => r.enabled && r.type === 'app' && app.toLowerCase() === r.value.toLowerCase()
    );

  return (
    <section
      id="analytics-section"
      aria-label="Application signatures, TLS SNI domains, and threat diagnostics"
      className="grid grid-cols-1 gap-5 lg:grid-cols-3"
    >
      {/* 1. Application Signatures */}
      <div className="flex flex-col rounded-2xl border border-line bg-surface p-5">
        <div className="flex items-center justify-between border-b border-line pb-3">
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 text-accent" />
            <h2 className="text-sm font-semibold text-ink">Application Signatures</h2>
          </div>
          <span className="font-mono text-xs text-ink-muted tabular-nums">
            {applications.length} detected
          </span>
        </div>

        <p className="mt-2 text-[11px] text-ink-muted">
          Click any application to filter matching packets below, or toggle blocking.
        </p>

        <div className="mt-3 max-h-80 space-y-2 overflow-y-auto pr-1">
          {applications.map((app) => {
            const blocked = isAppBlocked(app.name);
            const isSelected = activeCrossFilter?.toLowerCase() === app.name.toLowerCase();
            const canToggleRule = !['HTTPS', 'TCP', 'UDP', 'DNS', 'HTTP', 'Unknown'].includes(
              app.name
            );

            return (
              <div
                key={app.name}
                className={`rounded-xl border p-2.5 transition-colors ${
                  isSelected
                    ? 'border-accent bg-accent-soft'
                    : 'border-line bg-surface-raised/60 hover:border-line-strong'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() => onCrossFilter(isSelected ? '' : app.name)}
                    className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    title={`Filter Packet Dissector by ${app.name}`}
                  >
                    <Filter className={`h-3 w-3 shrink-0 ${isSelected ? 'text-accent' : 'text-ink-subtle'}`} />
                    <span className="truncate font-medium text-ink">{app.name}</span>
                    {blocked && (
                      <span className="rounded border border-danger/30 bg-danger-soft px-1.5 py-0.5 font-mono text-[9px] font-bold text-danger">
                        BLOCKED
                      </span>
                    )}
                  </button>

                  <div className="flex shrink-0 items-center gap-2">
                    <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                      {app.count}
                    </span>
                    <span className="font-mono text-[11px] font-semibold text-accent tabular-nums">
                      {app.percentage}%
                    </span>

                    {canToggleRule && (
                      <button
                        type="button"
                        onClick={() =>
                          blocked ? onQuickUnblockApp(app.name) : onQuickBlockApp(app.name)
                        }
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold transition-colors ${
                          blocked
                            ? 'border-line bg-surface text-ink-muted hover:text-ink'
                            : 'border-danger/30 bg-danger-soft text-danger hover:opacity-90'
                        }`}
                        title={blocked ? `Unblock ${app.name}` : `Block all ${app.name} traffic`}
                      >
                        {blocked ? (
                          <>
                            <ShieldCheck className="h-3 w-3" />
                            <span>Unblock</span>
                          </>
                        ) : (
                          <>
                            <ShieldBan className="h-3 w-3" />
                            <span>Block</span>
                          </>
                        )}
                      </button>
                    )}
                  </div>
                </div>

                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface">
                  <div
                    style={{ width: `${Math.min(100, app.percentage)}%` }}
                    className={`h-full rounded-full ${blocked ? 'bg-danger' : 'bg-accent'}`}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 2. Extracted TLS SNI & Domains */}
      <div className="flex flex-col rounded-2xl border border-line bg-surface p-5">
        <div className="flex items-center justify-between border-b border-line pb-3">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 text-success" />
            <h2 className="text-sm font-semibold text-ink">TLS SNI &amp; Hosts</h2>
          </div>
          <span className="font-mono text-xs text-ink-muted tabular-nums">
            {detected_snis.length} extracted
          </span>
        </div>

        <p className="mt-2 text-[11px] text-ink-muted">
          Hostnames extracted in plaintext from TLS ClientHello &amp; HTTP headers. Click to filter.
        </p>

        <div className="mt-3 max-h-80 space-y-2 overflow-y-auto pr-1">
          {detected_snis.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line py-10 text-center text-xs text-ink-muted">
              No TLS SNI handshakes detected in this capture.
            </div>
          ) : (
            detected_snis.map((item, idx) => {
              const blocked = isDomainBlocked(item.sni);
              const isSelected = activeCrossFilter?.toLowerCase() === item.sni.toLowerCase();

              return (
                <div
                  key={`${item.sni}-${idx}`}
                  className={`flex items-center justify-between gap-2 rounded-xl border p-2.5 text-xs transition-colors ${
                    isSelected
                      ? 'border-accent bg-accent-soft'
                      : 'border-line bg-surface-raised/60 hover:border-line-strong'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => onCrossFilter(isSelected ? '' : item.sni)}
                    className="flex min-w-0 flex-1 flex-col text-left"
                    title={`Filter Packet Dissector by ${item.sni}`}
                  >
                    <span className="truncate font-mono text-xs font-medium text-ink">
                      {item.sni}
                    </span>
                    <span className="text-[10px] text-ink-muted">{item.app}</span>
                  </button>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {blocked ? (
                      <button
                        type="button"
                        onClick={() => onQuickUnblockDomain(item.sni)}
                        className="rounded-md border border-danger/30 bg-danger-soft px-2 py-1 text-[10px] font-semibold text-danger transition-opacity hover:opacity-85"
                        title={`Remove domain block for ${item.sni}`}
                      >
                        Blocked · Undo
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onQuickBlockDomain(item.sni)}
                        className="rounded-md border border-danger/30 bg-surface px-2 py-1 text-[10px] font-semibold text-danger transition-colors hover:bg-danger-soft"
                        title={`Add firewall rule to drop ${item.sni}`}
                      >
                        Block
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* 3. Threat Diagnostics & Radar */}
      <div className="flex flex-col rounded-2xl border border-line bg-surface p-5">
        <div className="flex items-center justify-between border-b border-line pb-3">
          <div className="flex items-center gap-2">
            <AlertOctagon className="h-4 w-4 text-warning" />
            <h2 className="text-sm font-semibold text-ink">Threat Findings</h2>
          </div>
          <span className="rounded border border-warning/30 bg-warning-soft px-2 py-0.5 font-mono text-[11px] font-semibold text-warning tabular-nums">
            Score {threat_score}/100
          </span>
        </div>

        <p className="mt-2 text-[11px] text-ink-muted">
          Automated protocol risk signals with one-click NetCopilot investigation.
        </p>

        <div className="mt-3 max-h-80 space-y-2.5 overflow-y-auto pr-1">
          {threat_indicators.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line py-10 text-center">
              <CheckCircle className="mb-2 h-7 w-7 text-success" />
              <p className="text-xs font-semibold text-ink">No Protocol Anomalies Detected</p>
              <p className="mt-1 px-4 text-[11px] text-ink-muted">
                All flows in this capture match baseline policy expectations.
              </p>
            </div>
          ) : (
            threat_indicators.map((indicator, idx) => (
              <div
                key={idx}
                className="space-y-2 rounded-xl border border-line bg-surface-raised/60 p-3 text-xs"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="font-semibold text-ink">{indicator.title}</span>
                  <span
                    className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase ${getSeverityBadge(
                      indicator.severity
                    )}`}
                  >
                    {indicator.severity}
                  </span>
                </div>
                <p className="text-[11px] leading-relaxed text-ink-muted">
                  {indicator.description}
                </p>
                {indicator.suggested_action && (
                  <div className="rounded-lg border border-line bg-surface p-2 text-[10px] text-ink-muted">
                    <span className="font-semibold text-ink">Recommended: </span>
                    {indicator.suggested_action}
                  </div>
                )}
                {onInvestigateThreat && (
                  <button
                    type="button"
                    onClick={() =>
                      onInvestigateThreat(
                        `Investigate "${indicator.title}": ${indicator.description}`
                      )
                    }
                    className="inline-flex items-center gap-1.5 rounded-md border border-accent/30 bg-accent-soft px-2.5 py-1 text-[10px] font-semibold text-accent transition-opacity hover:opacity-90"
                  >
                    <Bot className="h-3 w-3" />
                    <span>Ask NetCopilot</span>
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
};
