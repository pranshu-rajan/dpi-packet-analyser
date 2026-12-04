'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { AnalysisResponse, FilterRule } from '@/types';
import {
  analyzeSample,
  uploadAndAnalyze,
  refilterCapture,
  getDatabaseRules,
  bulkSyncDatabaseRules,
  getCaptureSession,
} from '@/lib/api';
import { Navbar } from '@/components/Navbar';
import { WorkflowHeader } from '@/components/WorkflowHeader';
import { MetricCards } from '@/components/MetricCards';
import { PipelineFlowMap } from '@/components/PipelineFlowMap';
import { TrafficAnalytics } from '@/components/TrafficAnalytics';
import { PacketDissector } from '@/components/PacketDissector';
import { RuleManagerModal } from '@/components/RuleManagerModal';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';
import { CaptureHistoryModal } from '@/components/CaptureHistoryModal';
import { DashboardSkeleton } from '@/components/ui/DashboardSkeleton';
import { Sparkles, AlertCircle, UploadCloud, RefreshCw, X } from 'lucide-react';

export default function Dashboard() {
  const [analysis, setAnalysis] = useState<AnalysisResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [rules, setRules] = useState<FilterRule[]>([]);

  const [ruleModalOpen, setRuleModalOpen] = useState<boolean>(false);
  const [historyModalOpen, setHistoryModalOpen] = useState<boolean>(false);
  const [copilotOpen, setCopilotOpen] = useState<boolean>(false);
  const [pendingCopilotPrompt, setPendingCopilotPrompt] = useState<string | null>(null);

  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [globalDragActive, setGlobalDragActive] = useState<boolean>(false);

  // Cross-filtering state linking Analytics & Pipeline -> PacketDissector
  const [crossFilterQuery, setCrossFilterQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'FORWARDED' | 'DROPPED'>('ALL');

  const getErrorMessage = (err: unknown, fallback: string) =>
    err instanceof Error ? err.message : fallback;

  const showNotification = useCallback((msg: string) => {
    setActionNotice(msg);
  }, []);

  useEffect(() => {
    if (!actionNotice) return;
    const timer = window.setTimeout(() => setActionNotice(null), 4500);
    return () => window.clearTimeout(timer);
  }, [actionNotice]);

  const jumpToSection = (sectionId: string) => {
    const el = document.getElementById(sectionId);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const loadSample = async () => {
    setLoading(true);
    setError(null);
    try {
      let currentRules = rules;
      try {
        const dbRules = await getDatabaseRules();
        if (dbRules && dbRules.length > 0) {
          currentRules = dbRules;
          setRules(dbRules);
        }
      } catch (dbErr) {
        console.warn('Could not fetch DB rules, falling back to local state:', dbErr);
      }

      const data = await analyzeSample(currentRules);
      setAnalysis(data);
      if (data.active_rules && data.active_rules.length > 0) {
        setRules(data.active_rules);
      }
    } catch (err: unknown) {
      console.error(err);
      setError(
        getErrorMessage(
          err,
          'Failed to analyze sample capture. Ensure the FastAPI backend is running on port 8000.'
        )
      );
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (file: File) => {
    setLoading(true);
    setError(null);
    try {
      const data = await uploadAndAnalyze(file, rules);
      setAnalysis(data);
      setRules(data.active_rules || rules);
      setCrossFilterQuery('');
      setStatusFilter('ALL');
      showNotification(`Analyzed ${file.name} (${data.summary.total_packets.toLocaleString()} packets) and saved to PostgreSQL.`);
    } catch (err: unknown) {
      console.error(err);
      setError(getErrorMessage(err, 'Failed to upload and analyze PCAP.'));
    } finally {
      setLoading(false);
    }
  };

  const handleSaveAndApplyRules = async (updatedRules: FilterRule[]) => {
    if (!analysis) return;
    setLoading(true);
    setError(null);
    try {
      try {
        await bulkSyncDatabaseRules(updatedRules);
      } catch (dbErr) {
        console.warn('Database rule sync warning:', dbErr);
      }

      const data = await refilterCapture(analysis.analysis_id, updatedRules);
      setAnalysis(data);
      setRules(data.active_rules || updatedRules);
      setRuleModalOpen(false);
      showNotification(
        `Rules saved & applied. Dropped ${data.summary.dropped.toLocaleString()} packet(s).`
      );
    } catch (err: unknown) {
      console.error(err);
      setError(getErrorMessage(err, 'Failed to apply rules and refilter capture.'));
    } finally {
      setLoading(false);
    }
  };

  const handleSelectHistoricalCapture = async (analysisId: string) => {
    setLoading(true);
    setError(null);
    try {
      const data = await getCaptureSession(analysisId);
      setAnalysis(data);
      setCrossFilterQuery('');
      setStatusFilter('ALL');
      showNotification(`Loaded session ${data.filename} from PostgreSQL.`);
    } catch (err) {
      console.error(err);
      setError('Failed to load selected capture from database.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = window.setTimeout(() => void loadSample(), 0);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Global window drag-and-drop for .pcap / .cap files
  useEffect(() => {
    let dragCounter = 0;
    const onDragEnter = (e: DragEvent) => {
      if (e.dataTransfer?.types.includes('Files')) {
        dragCounter += 1;
        setGlobalDragActive(true);
      }
    };
    const onDragOver = (e: DragEvent) => {
      if (e.dataTransfer?.types.includes('Files')) {
        e.preventDefault();
      }
    };
    const onDragLeave = () => {
      dragCounter = Math.max(0, dragCounter - 1);
      if (dragCounter === 0) setGlobalDragActive(false);
    };
    const onDrop = (e: DragEvent) => {
      dragCounter = 0;
      setGlobalDragActive(false);
      const file = e.dataTransfer?.files?.[0];
      if (file && /\.(pcap|cap)$/i.test(file.name)) {
        e.preventDefault();
        void handleFileUpload(file);
      }
    };

    window.addEventListener('dragenter', onDragEnter);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('drop', onDrop);
    return () => {
      window.removeEventListener('dragenter', onDragEnter);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('drop', onDrop);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rules]);

  const handleQuickBlockDomain = (domain: string) => {
    const newRule: FilterRule = {
      id: `rule-quick-${Date.now()}`,
      type: 'domain',
      value: domain,
      action: 'drop',
      enabled: true,
      description: `Quick block for domain ${domain}`,
    };
    void handleSaveAndApplyRules([...rules, newRule]);
  };

  const handleQuickUnblockDomain = (domain: string) => {
    const lower = domain.toLowerCase();
    const updated = rules.map((r) =>
      r.enabled &&
      r.type === 'domain' &&
      (lower.includes(r.value.toLowerCase()) ||
        (r.value.startsWith('*.') && lower.endsWith(r.value.slice(1).toLowerCase())))
        ? { ...r, enabled: false }
        : r
    );
    void handleSaveAndApplyRules(updated);
  };

  const handleQuickBlockApp = (app: string) => {
    const newRule: FilterRule = {
      id: `rule-quick-${Date.now()}`,
      type: 'app',
      value: app,
      action: 'drop',
      enabled: true,
      description: `Quick block for app ${app}`,
    };
    void handleSaveAndApplyRules([...rules, newRule]);
  };

  const handleQuickUnblockApp = (app: string) => {
    const updated = rules.map((r) =>
      r.enabled && r.type === 'app' && r.value.toLowerCase() === app.toLowerCase()
        ? { ...r, enabled: false }
        : r
    );
    void handleSaveAndApplyRules(updated);
  };

  const handleApplySuggestedRule = (rule: FilterRule) => {
    void handleSaveAndApplyRules([...rules, rule]);
  };

  const handleCrossFilter = (query: string) => {
    setCrossFilterQuery(query);
    if (query) {
      jumpToSection('dissector-section');
    }
  };

  const handleStatusFilter = (status: 'ALL' | 'FORWARDED' | 'DROPPED') => {
    setStatusFilter(status);
    jumpToSection('dissector-section');
  };

  const handleInvestigateThreat = (prompt: string) => {
    setPendingCopilotPrompt(prompt);
    setCopilotOpen(true);
  };

  return (
    <div className="flex min-h-screen flex-col bg-canvas text-ink">
      {/* Global Drag-and-Drop Overlay */}
      {globalDragActive && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-canvas/90 p-6 backdrop-blur-xs">
          <div className="flex max-w-md flex-col items-center gap-3 rounded-2xl border-2 border-dashed border-accent bg-surface p-10 text-center shadow-2xl">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-accent-soft text-accent">
              <UploadCloud className="h-6 w-6" />
            </div>
            <h2 className="text-base font-semibold text-ink">Drop PCAP Capture to Inspect</h2>
            <p className="text-xs text-ink-muted">
              Supports standard <code className="font-mono text-ink">.pcap</code> and{' '}
              <code className="font-mono text-ink">.cap</code> files up to 50 MB.
            </p>
          </div>
        </div>
      )}

      <Navbar
        analysis={analysis}
        loading={loading}
        rules={rules}
        onFileUpload={handleFileUpload}
        onOpenRules={() => setRuleModalOpen(true)}
        onOpenHistory={() => setHistoryModalOpen(true)}
        onToggleCopilot={() => setCopilotOpen((open) => !open)}
        copilotOpen={copilotOpen}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 space-y-5 px-4 py-5 sm:px-6 lg:px-8">
        {/* Toast Notice */}
        {actionNotice && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 rounded-xl border border-accent/40 bg-accent-soft px-4 py-2.5 text-xs text-ink"
          >
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 shrink-0 text-accent" />
              <span>{actionNotice}</span>
            </div>
            <button
              type="button"
              onClick={() => setActionNotice(null)}
              aria-label="Dismiss notification"
              className="rounded p-1 text-ink-muted hover:text-ink"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Error Banner with Recovery Action */}
        {error && (
          <div
            role="alert"
            className="flex flex-col justify-between gap-3 rounded-xl border border-danger/30 bg-danger-soft p-4 text-xs text-danger sm:flex-row sm:items-center"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <p className="font-semibold">Backend / Inspection Error</p>
                <p className="mt-0.5 text-ink">{error}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void loadSample()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-danger/40 bg-surface px-3 py-1.5 text-xs font-semibold text-danger hover:opacity-90"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </button>
          </div>
        )}

        {/* Guided Workflow & Dropzone */}
        <WorkflowHeader
          analysis={analysis}
          rules={rules}
          loading={loading}
          onFileUpload={handleFileUpload}
          onLoadSample={loadSample}
          onOpenRules={() => setRuleModalOpen(true)}
          onOpenHistory={() => setHistoryModalOpen(true)}
          onJumpToSection={jumpToSection}
        />

        {/* Telemetry Body */}
        {loading && !analysis ? (
          <DashboardSkeleton />
        ) : (
          <>
            <MetricCards analysis={analysis} onFilterStatus={handleStatusFilter} />

            <PipelineFlowMap
              analysis={analysis}
              onSelectStatusFilter={handleStatusFilter}
            />

            <TrafficAnalytics
              analysis={analysis}
              activeCrossFilter={crossFilterQuery}
              onCrossFilter={handleCrossFilter}
              onQuickBlockDomain={handleQuickBlockDomain}
              onQuickUnblockDomain={handleQuickUnblockDomain}
              onQuickBlockApp={handleQuickBlockApp}
              onQuickUnblockApp={handleQuickUnblockApp}
              onInvestigateThreat={handleInvestigateThreat}
            />

            <PacketDissector
              key={analysis?.analysis_id || 'initial'}
              analysisId={analysis?.analysis_id}
              refreshKey={analysis?.timestamp}
              searchQuery={crossFilterQuery}
              onSearchQueryChange={setCrossFilterQuery}
              statusFilter={statusFilter}
              onStatusFilterChange={setStatusFilter}
              onClearExternalFilters={() => {
                setCrossFilterQuery('');
                setStatusFilter('ALL');
              }}
            />
          </>
        )}
      </main>

      <footer className="border-t border-line bg-surface py-4 text-xs text-ink-muted">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-2 px-4 sm:flex-row sm:px-6 lg:px-8">
          <span>DPI Workbench v3.0 · Layer-7 Inspection &amp; Policy Enforcement</span>
          <span className="font-mono text-[11px] text-ink-subtle">
            Python DPI Core · FastAPI · Next.js · Tailwind CSS · PostgreSQL / Supabase
          </span>
        </div>
      </footer>

      <RuleManagerModal
        key={ruleModalOpen ? 'rules-open' : 'rules-closed'}
        isOpen={ruleModalOpen}
        onClose={() => setRuleModalOpen(false)}
        rules={rules}
        onSaveAndApply={handleSaveAndApplyRules}
        loading={loading}
      />

      <CaptureHistoryModal
        isOpen={historyModalOpen}
        onClose={() => setHistoryModalOpen(false)}
        onSelectCapture={handleSelectHistoricalCapture}
        activeAnalysisId={analysis?.analysis_id}
      />

      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        analysis={analysis}
        onApplySuggestedRule={handleApplySuggestedRule}
        pendingPrompt={pendingCopilotPrompt}
        onPendingPromptConsumed={() => setPendingCopilotPrompt(null)}
      />
    </div>
  );
}
