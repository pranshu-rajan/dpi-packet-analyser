'use client';

import React from 'react';
import { Layers, Gauge, ShieldCheck, AlertTriangle } from 'lucide-react';
import { AnalysisResponse } from '@/types';

interface MetricCardsProps {
  analysis: AnalysisResponse | null;
  onFilterStatus?: (status: 'ALL' | 'FORWARDED' | 'DROPPED') => void;
}

export const MetricCards: React.FC<MetricCardsProps> = ({ analysis, onFilterStatus }) => {
  if (!analysis) return null;

  const { summary, threat_score, threat_indicators, filename, duration_ms, throughput_mbps } =
    analysis;

  const formatBytes = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const getThreatMeta = (score: number) => {
    if (score >= 70) {
      return {
        textClass: 'text-danger',
        strokeColor: 'var(--danger)',
        badgeClass: 'border-danger/30 bg-danger-soft text-danger',
        label: 'CRITICAL',
      };
    }
    if (score >= 35) {
      return {
        textClass: 'text-warning',
        strokeColor: 'var(--warning)',
        badgeClass: 'border-warning/30 bg-warning-soft text-warning',
        label: 'ELEVATED',
      };
    }
    return {
      textClass: 'text-success',
      strokeColor: 'var(--success)',
      badgeClass: 'border-success/30 bg-success-soft text-success',
      label: 'SECURE',
    };
  };

  const threatMeta = getThreatMeta(threat_score);
  const total = Math.max(1, summary.total_packets);
  const tcpPct = (summary.tcp_packets / total) * 100;
  const udpPct = (summary.udp_packets / total) * 100;
  const dropPct = (summary.dropped / total) * 100;
  const fwdPct = 100 - dropPct;

  // Radial gauge arc calculation (half circle: r=28, circumference = pi * 28 ≈ 87.96)
  const radius = 28;
  const arcLength = Math.PI * radius;
  const dashOffset = arcLength - (Math.min(100, Math.max(0, threat_score)) / 100) * arcLength;

  return (
    <section aria-label="Capture telemetry metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
      {/* 1. Total Packets */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-ink-muted">Total Packets</span>
          <div className="rounded-lg bg-accent-soft p-1.5 text-accent">
            <Layers className="h-4 w-4" />
          </div>
        </div>

        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold tracking-tight text-ink tabular-nums">
            {summary.total_packets.toLocaleString()}
          </span>
          <span className="text-xs text-ink-subtle">pkts</span>
        </div>

        <div className="mt-3 space-y-1.5">
          <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
            <div style={{ width: `${tcpPct}%` }} className="h-full bg-accent" />
            <div style={{ width: `${udpPct}%` }} className="h-full bg-signal" />
          </div>
          <div className="flex items-center justify-between font-mono text-[11px] text-ink-muted tabular-nums">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-accent" />
              TCP {summary.tcp_packets}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-signal" />
              UDP {summary.udp_packets}
            </span>
          </div>
        </div>
      </div>

      {/* 2. Volume & Python Engine Throughput */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-ink-muted">Volume &amp; Throughput</span>
          <div className="rounded-lg bg-signal-soft p-1.5 text-signal">
            <Gauge className="h-4 w-4" />
          </div>
        </div>

        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold tracking-tight text-ink tabular-nums">
            {formatBytes(summary.total_bytes)}
          </span>
        </div>

        <div className="mt-3 flex items-center justify-between gap-2 text-[11px]">
          <span className="truncate font-mono text-ink-muted" title={filename}>
            {filename}
          </span>
          <span className="shrink-0 rounded bg-surface-raised px-1.5 py-0.5 font-mono text-signal tabular-nums">
            {duration_ms ? `${duration_ms.toFixed(1)} ms` : 'fast-path'}
            {throughput_mbps ? ` · ${throughput_mbps.toFixed(1)} Mbps` : ''}
          </span>
        </div>
      </div>

      {/* 3. Policy Enforcement (Forwarded vs Dropped) */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-ink-muted">Policy Enforcement</span>
          <div className="rounded-lg bg-success-soft p-1.5 text-success">
            <ShieldCheck className="h-4 w-4" />
          </div>
        </div>

        <div className="mt-2 flex items-baseline justify-between gap-2">
          <div>
            <span className="font-mono text-2xl font-bold tracking-tight text-success tabular-nums">
              {summary.forwarded.toLocaleString()}
            </span>
            <span className="ml-1 text-xs text-ink-subtle">fwd</span>
          </div>
          <div className="text-right">
            <span
              className={`font-mono text-xl font-bold tracking-tight tabular-nums ${
                summary.dropped > 0 ? 'text-danger' : 'text-ink-subtle'
              }`}
            >
              {summary.dropped.toLocaleString()}
            </span>
            <span className="ml-1 text-xs text-ink-subtle">drop</span>
          </div>
        </div>

        <div className="mt-3 space-y-1.5">
          <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
            <div style={{ width: `${fwdPct}%` }} className="h-full bg-success" />
            <div style={{ width: `${dropPct}%` }} className="h-full bg-danger" />
          </div>
          <div className="flex items-center justify-between text-[11px] text-ink-muted">
            <span className="font-mono tabular-nums">{dropPct.toFixed(1)}% blocked</span>
            {summary.dropped > 0 && onFilterStatus && (
              <button
                type="button"
                onClick={() => onFilterStatus('DROPPED')}
                className="font-medium text-danger hover:underline"
              >
                Inspect dropped →
              </button>
            )}
          </div>
        </div>
      </div>

      {/* 4. Threat Risk Score (SVG Radial Arc) */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-ink-muted">Threat Risk Index</span>
          <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${threatMeta.badgeClass}`}>
            {threatMeta.label}
          </span>
        </div>

        <div className="mt-2 flex items-center justify-between gap-3">
          <div className="flex items-baseline gap-1.5">
            <span className={`font-mono text-2xl font-bold tracking-tight tabular-nums ${threatMeta.textClass}`}>
              {threat_score}
            </span>
            <span className="font-mono text-xs text-ink-subtle">/100</span>
          </div>

          <svg
            width="72"
            height="40"
            viewBox="0 0 72 40"
            aria-label={`Threat score ${threat_score} out of 100`}
            className="shrink-0 overflow-visible"
          >
            <path
              d="M 8 36 A 28 28 0 0 1 64 36"
              fill="none"
              stroke="var(--surface-raised)"
              strokeWidth="6"
              strokeLinecap="round"
            />
            <path
              d="M 8 36 A 28 28 0 0 1 64 36"
              fill="none"
              stroke={threatMeta.strokeColor}
              strokeWidth="6"
              strokeLinecap="round"
              strokeDasharray={arcLength}
              strokeDashoffset={dashOffset}
            />
          </svg>
        </div>

        <div className="mt-2 flex items-center gap-1.5 text-[11px] text-ink-muted">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warning" />
          <span className="tabular-nums">
            {threat_indicators.length} security finding{threat_indicators.length === 1 ? '' : 's'}
          </span>
        </div>
      </div>
    </section>
  );
};
