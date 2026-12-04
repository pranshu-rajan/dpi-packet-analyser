'use client';

import React, { useRef, useState } from 'react';
import {
  Shield,
  Upload,
  Download,
  Sliders,
  Bot,
  History,
  LogIn,
  LogOut,
  ChevronDown,
} from 'lucide-react';
import { AnalysisResponse, FilterRule } from '@/types';
import { API_BASE } from '@/lib/api';
import { ThemeToggle } from './ThemeToggle';
import { useAuth } from '@/context/AuthContext';
import { AuthModal } from './AuthModal';

interface NavbarProps {
  analysis: AnalysisResponse | null;
  loading: boolean;
  rules: FilterRule[];
  onFileUpload: (file: File) => void;
  onOpenRules: () => void;
  onOpenHistory: () => void;
  onToggleCopilot: () => void;
  copilotOpen: boolean;
}

export const Navbar: React.FC<NavbarProps> = ({
  analysis,
  loading,
  rules,
  onFileUpload,
  onOpenRules,
  onOpenHistory,
  onToggleCopilot,
  copilotOpen,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const { user, signOut } = useAuth();
  const [authModalOpen, setAuthModalOpen] = useState(false);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onFileUpload(file);
      e.target.value = '';
    }
  };

  const activeRulesCount = rules.filter((r) => r.enabled).length;

  return (
    <header className="sticky top-0 z-40 w-full border-b border-line bg-surface/95 backdrop-blur-sm">
      <div className="mx-auto flex h-15 max-w-7xl items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
        {/* Left: Brand + Active Session Switcher */}
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-accent/30 bg-accent-soft text-accent">
            <Shield className="h-4.5 w-4.5" />
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold tracking-tight text-ink sm:text-base">
                DPI Workbench
              </span>
              <span className="rounded border border-line bg-surface-raised px-1.5 py-0.5 font-mono text-[10px] font-medium text-ink-muted">
                v3.0
              </span>
            </div>
            <p className="hidden text-[11px] text-ink-muted sm:block">
              Layer-7 Packet Inspection &amp; Firewall Console
            </p>
          </div>

          {analysis && (
            <button
              type="button"
              onClick={onOpenHistory}
              className="hidden lg:inline-flex items-center gap-2 rounded-lg border border-line bg-surface-raised px-2.5 py-1.5 text-xs text-ink transition-colors hover:border-line-strong"
              title="Switch capture session or view PostgreSQL history"
            >
              <span className="h-2 w-2 rounded-full bg-success" aria-hidden="true" />
              <span className="max-w-[140px] truncate font-mono text-[11px] font-medium">
                {analysis.filename}
              </span>
              <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                {analysis.summary.total_packets.toLocaleString()} pkts
              </span>
              <ChevronDown className="h-3.5 w-3.5 text-ink-muted" />
            </button>
          )}
        </div>

        {/* Right: Focused Primary & Secondary Actions */}
        <div className="flex items-center gap-1.5 sm:gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,.cap"
            className="hidden"
            onChange={handleFileChange}
            aria-label="Upload PCAP file"
          />

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={loading}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-accent px-3 text-xs font-semibold text-accent-ink transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Upload PCAP</span>
          </button>

          <button
            type="button"
            onClick={onOpenHistory}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 text-xs font-medium text-ink-muted transition-colors hover:border-line-strong hover:bg-surface-raised hover:text-ink lg:hidden"
            title="Capture history"
            aria-label="Capture history"
          >
            <History className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={onOpenRules}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 text-xs font-medium text-ink transition-colors hover:border-line-strong hover:bg-surface-raised"
            title="Manage Layer-7 firewall blocking rules"
          >
            <Sliders className="h-3.5 w-3.5 text-warning" />
            <span className="hidden sm:inline">Rules</span>
            {activeRulesCount > 0 && (
              <span className="rounded-full bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold text-warning tabular-nums">
                {activeRulesCount}
              </span>
            )}
          </button>

          {analysis?.output_pcap_name && (
            <a
              href={`${API_BASE}/api/analyze/download/${analysis.output_pcap_name}`}
              download={analysis.output_pcap_name}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 text-xs font-medium text-success transition-colors hover:border-success/50 hover:bg-success-soft"
              title="Download sanitized output PCAP with blocked packets removed"
            >
              <Download className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Export PCAP</span>
            </a>
          )}

          <button
            type="button"
            onClick={onToggleCopilot}
            aria-expanded={copilotOpen}
            className={`inline-flex h-9 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium transition-colors ${
              copilotOpen
                ? 'border-accent bg-accent-soft text-accent'
                : 'border-line bg-surface text-ink hover:border-line-strong hover:bg-surface-raised'
            }`}
            title="Open NetCopilot AI Security Assistant"
          >
            <Bot className="h-3.5 w-3.5 text-accent" />
            <span className="hidden sm:inline">NetCopilot</span>
          </button>

          {user ? (
            <div className="inline-flex h-9 items-center gap-1 rounded-lg border border-line bg-surface-raised pl-2.5 pr-1 text-xs">
              <span
                className="max-w-[110px] truncate font-mono text-[11px] text-ink"
                title={user.email || 'Signed in analyst'}
              >
                {user.email?.split('@')[0] || 'Analyst'}
              </span>
              <button
                type="button"
                onClick={() => signOut()}
                className="rounded p-1 text-ink-muted transition-colors hover:bg-surface hover:text-danger"
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setAuthModalOpen(true)}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 text-xs font-medium text-ink transition-colors hover:border-line-strong hover:bg-surface-raised"
              title="Sign in to save personal captures and rules"
            >
              <LogIn className="h-3.5 w-3.5 text-ink-muted" />
              <span className="hidden md:inline">Sign In</span>
            </button>
          )}

          <ThemeToggle />
        </div>
      </div>

      <AuthModal isOpen={authModalOpen} onClose={() => setAuthModalOpen(false)} />
    </header>
  );
};
