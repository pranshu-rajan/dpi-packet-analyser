'use client';

import React, { useState } from 'react';
import { Cpu, ArrowRight } from 'lucide-react';
import { AnalysisResponse } from '@/types';

interface PipelineFlowMapProps {
  analysis: AnalysisResponse | null;
  onSelectStatusFilter?: (status: 'ALL' | 'FORWARDED' | 'DROPPED') => void;
}

export const PipelineFlowMap: React.FC<PipelineFlowMapProps> = ({
  analysis,
  onSelectStatusFilter,
}) => {
  const [hoveredShard, setHoveredShard] = useState<string | null>(null);

  if (!analysis) return null;

  const { summary, thread_stats } = analysis;
  const lbs = thread_stats.lbs || [];
  const fps = thread_stats.fps || [];
  const totalPkts = Math.max(1, summary.total_packets);

  return (
    <section
      aria-label="Python DPI multi-shard pipeline flow"
      className="rounded-2xl border border-line bg-surface p-4 sm:p-5"
    >
      <div className="flex flex-col gap-2 border-b border-line pb-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-accent-soft text-accent">
            <Cpu className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-ink">
              Python Multi-Shard Inspection Pipeline
            </h2>
            <p className="text-[11px] text-ink-muted">
              5-tuple consistent hashing routes bidirectional flows through Load Balancers to Fast Path shards.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] text-ink-muted tabular-nums">
          <span>{lbs.length} LB</span>
          <span>→</span>
          <span>{fps.length} FP</span>
          {hoveredShard && (
            <span className="rounded border border-accent/40 bg-accent-soft px-2 py-0.5 text-accent">
              {hoveredShard}
            </span>
          )}
        </div>
      </div>

      {/* 4-Stage Pipeline Grid */}
      <div className="mt-4 grid grid-cols-1 items-center gap-3 md:grid-cols-11">
        {/* Stage 1: Input PCAP */}
        <div className="md:col-span-2 rounded-xl border border-line bg-surface-raised p-3">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-subtle">
            1. Ingest
          </div>
          <div className="mt-1 truncate font-mono text-xs font-semibold text-ink" title={analysis.filename}>
            {analysis.filename}
          </div>
          <div className="mt-1 font-mono text-sm font-bold text-accent tabular-nums">
            {summary.total_packets.toLocaleString()} pkts
          </div>
        </div>

        <div className="hidden justify-center text-ink-subtle md:flex md:col-span-1">
          <ArrowRight className="h-4 w-4" />
        </div>

        {/* Stage 2: Load Balancers */}
        <div className="md:col-span-2 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-subtle">
            2. Load Balancers
          </div>
          {lbs.length === 0 ? (
            <div className="rounded-lg border border-line bg-surface-raised p-2 text-[11px] text-ink-muted">
              Cached session
            </div>
          ) : (
            lbs.map((lb) => {
              const count = lb.dispatched || 0;
              const pct = ((count / totalPkts) * 100).toFixed(0);
              return (
                <div
                  key={lb.id}
                  onMouseEnter={() => setHoveredShard(`LB${lb.id}: ${count} pkts (${pct}%)`)}
                  onMouseLeave={() => setHoveredShard(null)}
                  className="rounded-lg border border-line bg-surface-raised px-2.5 py-1.5 transition-colors hover:border-signal"
                >
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="font-semibold text-signal">LB{lb.id}</span>
                    <span className="text-ink tabular-nums">{count} pkts</span>
                  </div>
                  <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-surface">
                    <div style={{ width: `${pct}%` }} className="h-full bg-signal" />
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="hidden justify-center text-ink-subtle md:flex md:col-span-1">
          <ArrowRight className="h-4 w-4" />
        </div>

        {/* Stage 3: Fast Path Shards */}
        <div className="md:col-span-2 space-y-1.5">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-subtle">
            3. Fast Path Shards
          </div>
          {fps.length === 0 ? (
            <div className="rounded-lg border border-line bg-surface-raised p-2 text-[11px] text-ink-muted">
              Restored from DB
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-1.5">
              {fps.map((fp) => {
                const count = fp.processed || 0;
                const pct = ((count / totalPkts) * 100).toFixed(0);
                return (
                  <div
                    key={fp.id}
                    onMouseEnter={() => setHoveredShard(`FP${fp.id}: ${count} pkts (${pct}%)`)}
                    onMouseLeave={() => setHoveredShard(null)}
                    className="rounded-lg border border-line bg-surface-raised px-2 py-1.5 transition-colors hover:border-accent"
                  >
                    <div className="flex items-center justify-between font-mono text-[10px]">
                      <span className="font-semibold text-accent">FP{fp.id}</span>
                      <span className="text-ink tabular-nums">{count}</span>
                    </div>
                    <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-surface">
                      <div style={{ width: `${pct}%` }} className="h-full bg-accent" />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="hidden justify-center text-ink-subtle md:flex md:col-span-1">
          <ArrowRight className="h-4 w-4" />
        </div>

        {/* Stage 4: Egress Decision */}
        <div className="md:col-span-2 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-subtle">
            4. Policy Output
          </div>
          <button
            type="button"
            onClick={() => onSelectStatusFilter?.('FORWARDED')}
            className="flex w-full items-center justify-between rounded-lg border border-success/30 bg-success-soft px-3 py-1.5 text-left transition-opacity hover:opacity-90"
            title="Click to filter forwarded packets below"
          >
            <span className="text-[11px] font-semibold text-success">Forwarded</span>
            <span className="font-mono text-xs font-bold text-success tabular-nums">
              {summary.forwarded.toLocaleString()}
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectStatusFilter?.('DROPPED')}
            className="flex w-full items-center justify-between rounded-lg border border-danger/30 bg-danger-soft px-3 py-1.5 text-left transition-opacity hover:opacity-90"
            title="Click to filter dropped packets below"
          >
            <span className="text-[11px] font-semibold text-danger">Dropped</span>
            <span className="font-mono text-xs font-bold text-danger tabular-nums">
              {summary.dropped.toLocaleString()}
            </span>
          </button>
        </div>
      </div>
    </section>
  );
};
