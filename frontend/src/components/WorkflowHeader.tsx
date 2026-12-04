'use client';

import React, { useRef, useState } from 'react';
import {
  UploadCloud,
  SearchCode,
  ShieldCheck,
  RefreshCw,
  ChevronUp,
  ChevronDown,
  History,
  Download,
} from 'lucide-react';
import { AnalysisResponse, FilterRule } from '@/types';
import { API_BASE } from '@/lib/api';

interface WorkflowHeaderProps {
  analysis: AnalysisResponse | null;
  rules: FilterRule[];
  loading: boolean;
  onFileUpload: (file: File) => void;
  onLoadSample: () => void;
  onOpenRules: () => void;
  onOpenHistory: () => void;
  onJumpToSection: (sectionId: string) => void;
}

export const WorkflowHeader: React.FC<WorkflowHeaderProps> = ({
  analysis,
  rules,
  loading,
  onFileUpload,
  onLoadSample,
  onOpenRules,
  onOpenHistory,
  onJumpToSection,
}) => {
  const [collapsed, setCollapsed] = useState(false);
  const [dropActive, setDropActive] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const activeRulesCount = rules.filter((r) => r.enabled).length;
  const droppedCount = analysis?.summary.dropped ?? 0;
  const sniCount = analysis?.detected_snis.length ?? 0;

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDropActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) onFileUpload(file);
  };

  return (
    <section
      aria-label="Capture inspection workflow"
      className="rounded-2xl border border-line bg-surface shadow-xs"
    >
      {/* Top Orientation Header */}
      <div className="flex flex-col gap-3 border-b border-line px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between sm:px-5">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-sm font-semibold text-ink sm:text-base">
              Deep Packet Inspection &amp; Layer-7 Policy Workbench
            </h1>
            {analysis && (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-success/30 bg-success-soft px-2 py-0.5 font-mono text-[11px] font-medium text-success">
                <span className="h-1.5 w-1.5 rounded-full bg-success" />
                Active: {analysis.filename}
              </span>
            )}
          </div>
          <p className="text-xs text-ink-muted">
            Inspect encrypted HTTPS (TLS SNI), HTTP &amp; DNS traffic without decryption, enforce Layer-7 firewall rules, and export sanitized{' '}
            <code className="rounded bg-surface-raised px-1 py-0.5 font-mono text-[11px] text-ink">
              .pcap
            </code>{' '}
            captures.
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={onLoadSample}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-raised px-2.5 py-1.5 text-xs font-medium text-ink transition-colors hover:border-line-strong disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 text-accent ${loading ? 'animate-spin' : ''}`} />
            <span>Load Sample</span>
          </button>

          <button
            type="button"
            onClick={onOpenHistory}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-raised px-2.5 py-1.5 text-xs font-medium text-ink transition-colors hover:border-line-strong"
          >
            <History className="h-3.5 w-3.5 text-signal" />
            <span>History</span>
          </button>

          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-expanded={!collapsed}
            className="inline-flex items-center gap-1 rounded-lg border border-line px-2 py-1.5 text-xs text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink"
            title={collapsed ? 'Show 3-step workflow guide' : 'Minimize workflow guide'}
          >
            <span className="hidden sm:inline">{collapsed ? 'Guide' : 'Minimize'}</span>
            {collapsed ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronUp className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>

      {/* Collapsible 3-Step Interactive Guide + Drag-and-Drop */}
      {!collapsed && (
        <div className="grid grid-cols-1 gap-3 p-4 sm:p-5 lg:grid-cols-3">
          {/* Step 1: Dropzone / Capture Input */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDropActive(true);
            }}
            onDragLeave={() => setDropActive(false)}
            onDrop={handleDrop}
            className={`group flex flex-col justify-between rounded-xl border border-dashed p-3.5 transition-colors ${
              dropActive
                ? 'border-accent bg-accent-soft'
                : 'border-line-strong bg-surface-raised/60 hover:border-accent/60'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.cap"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) {
                  onFileUpload(file);
                  e.target.value = '';
                }
              }}
            />
            <div className="flex items-start gap-3">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-accent-soft font-mono text-xs font-bold text-accent">
                1
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-ink">Capture Input</span>
                  <UploadCloud className="h-4 w-4 text-accent" />
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
                  Drag &amp; drop any <code className="font-mono text-ink">.pcap</code> or{' '}
                  <code className="font-mono text-ink">.cap</code> file (up to 50 MB) or run the built-in capture.
                </p>
              </div>
            </div>

            <div className="mt-3 flex items-center gap-2">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={loading}
                className="rounded-md bg-accent px-2.5 py-1 text-[11px] font-semibold text-accent-ink transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                Choose File
              </button>
              <button
                type="button"
                onClick={onLoadSample}
                disabled={loading}
                className="rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink transition-colors hover:border-line-strong disabled:opacity-50"
              >
                Use Sample
              </button>
            </div>
          </div>

          {/* Step 2: Inspect L7 SNI & Packets */}
          <div className="flex flex-col justify-between rounded-xl border border-line bg-surface-raised/60 p-3.5">
            <div className="flex items-start gap-3">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-signal-soft font-mono text-xs font-bold text-signal">
                2
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-ink">Inspect L7 Domains &amp; Bytes</span>
                  <SearchCode className="h-4 w-4 text-signal" />
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
                  Click any app or TLS SNI below to cross-filter packets, then click a packet row to dissect headers &amp; hex bytes.
                </p>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                {sniCount} SNIs · Score {analysis?.threat_score ?? 0}/100
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => onJumpToSection('analytics-section')}
                  className="rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink transition-colors hover:border-line-strong"
                >
                  Analytics
                </button>
                <button
                  type="button"
                  onClick={() => onJumpToSection('dissector-section')}
                  className="rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink transition-colors hover:border-line-strong"
                >
                  Dissector
                </button>
              </div>
            </div>
          </div>

          {/* Step 3: Enforce Rules & Export Clean PCAP */}
          <div className="flex flex-col justify-between rounded-xl border border-line bg-surface-raised/60 p-3.5">
            <div className="flex items-start gap-3">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-success-soft font-mono text-xs font-bold text-success">
                3
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-ink">Block &amp; Export Clean PCAP</span>
                  <ShieldCheck className="h-4 w-4 text-success" />
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
                  Add IP, App, Domain, or Port rules to drop unwanted flows and download a sanitized output capture.
                </p>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                {activeRulesCount} rule{activeRulesCount === 1 ? '' : 's'} · {droppedCount} dropped
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={onOpenRules}
                  className="rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink transition-colors hover:border-line-strong"
                >
                  Configure Rules
                </button>
                {analysis?.output_pcap_name && (
                  <a
                    href={`${API_BASE}/api/analyze/download/${analysis.output_pcap_name}`}
                    download={analysis.output_pcap_name}
                    className="inline-flex items-center gap-1 rounded-md border border-success/40 bg-success-soft px-2.5 py-1 text-[11px] font-semibold text-success transition-opacity hover:opacity-90"
                  >
                    <Download className="h-3 w-3" />
                    <span>Export</span>
                  </a>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
