'use client';

import React, { useState, useEffect } from 'react';
import {
  X,
  Database,
  Clock,
  FileArchive,
  Trash2,
  ArrowRight,
  RefreshCw,
  CheckCircle2,
} from 'lucide-react';
import { CaptureHistoryItem } from '@/types';
import { getCaptureHistory, deleteCaptureSession } from '@/lib/api';
import { DialogShell } from './ui/DialogShell';

interface CaptureHistoryModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSelectCapture: (analysisId: string) => void;
  activeAnalysisId?: string;
}

export const CaptureHistoryModal: React.FC<CaptureHistoryModalProps> = ({
  isOpen,
  onClose,
  onSelectCapture,
  activeAnalysisId,
}) => {
  const [history, setHistory] = useState<CaptureHistoryItem[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const fetchHistory = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getCaptureHistory();
      setHistory(data);
    } catch (err) {
      console.error(err);
      setError('Failed to load capture telemetry from database.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      const timer = window.setTimeout(() => void fetchHistory(), 0);
      return () => window.clearTimeout(timer);
    }
  }, [isOpen]);

  const handleDelete = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await deleteCaptureSession(id);
      setHistory((prev) => prev.filter((item) => item.id !== id));
    } catch (err) {
      console.error('Failed to delete capture session:', err);
    }
  };

  return (
    <DialogShell isOpen={isOpen} onClose={onClose} titleId="history-modal-title" maxWidthClass="max-w-3xl">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-line px-6 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-signal-soft text-signal">
            <Database className="h-4.5 w-4.5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 id="history-modal-title" className="text-base font-semibold text-ink">
                Capture Telemetry &amp; History
              </h2>
              <span className="rounded border border-signal/30 bg-signal-soft px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-signal">
                PostgreSQL
              </span>
            </div>
            <p className="text-xs text-ink-muted">
              Reload any previously analyzed PCAP session, ruleset, and flow telemetry.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close capture history"
          className="rounded-lg p-1.5 text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink"
        >
          <X className="h-4.5 w-4.5" />
        </button>
      </div>

      {/* Body */}
      <div className="flex-1 space-y-4 overflow-y-auto p-6">
        <div className="flex items-center justify-between text-xs">
          <span className="text-ink-muted tabular-nums">
            {history.length} saved capture session{history.length === 1 ? '' : 's'}
          </span>
          <button
            type="button"
            onClick={fetchHistory}
            disabled={loading}
            className="inline-flex items-center gap-1 font-medium text-accent hover:underline disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        <div className="max-h-80 space-y-2.5 overflow-y-auto pr-1">
          {loading && history.length === 0 ? (
            <div className="flex flex-col items-center gap-2 py-12 text-xs text-ink-muted">
              <RefreshCw className="h-5 w-5 animate-spin text-accent" />
              <span>Querying PostgreSQL telemetry...</span>
            </div>
          ) : error ? (
            <div className="rounded-xl border border-danger/30 bg-danger-soft p-4 text-center text-xs text-danger">
              {error}
            </div>
          ) : history.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line py-12 text-center text-xs text-ink-muted">
              No saved captures yet. Upload a PCAP or load the sample capture to persist telemetry.
            </div>
          ) : (
            history.map((item) => {
              const isActive = activeAnalysisId === item.id;
              const formattedSize = (item.file_size_bytes / 1024).toFixed(1);
              return (
                <div
                  key={item.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => {
                    onSelectCapture(item.id);
                    onClose();
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelectCapture(item.id);
                      onClose();
                    }
                  }}
                  className={`group flex cursor-pointer items-center justify-between gap-3 rounded-xl border p-3.5 text-xs transition-colors ${
                    isActive
                      ? 'border-accent bg-accent-soft'
                      : 'border-line bg-surface-raised/60 hover:border-line-strong'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line bg-surface text-accent">
                      <FileArchive className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-semibold text-ink">{item.filename}</span>
                        {isActive && (
                          <span className="inline-flex items-center gap-1 rounded border border-accent/40 bg-surface px-1.5 py-0.5 text-[10px] font-semibold text-accent">
                            <CheckCircle2 className="h-2.5 w-2.5" />
                            <span>Active</span>
                          </span>
                        )}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] text-ink-muted tabular-nums">
                        <span>{item.total_packets.toLocaleString()} pkts</span>
                        <span className="text-success">{item.processed_packets} fwd</span>
                        {item.dropped_packets > 0 && (
                          <span className="text-danger">{item.dropped_packets} drop</span>
                        )}
                        <span>{formattedSize} KB</span>
                        {item.duration_ms > 0 && <span>{item.duration_ms.toFixed(1)} ms</span>}
                      </div>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <div className="hidden text-right sm:block">
                      <div className="flex items-center justify-end gap-1 text-[10px] text-ink-muted">
                        <Clock className="h-3 w-3" />
                        <span>
                          {item.created_at ? new Date(item.created_at).toLocaleDateString() : 'Recent'}
                        </span>
                      </div>
                      <span className="font-mono text-[10px] text-ink-subtle">
                        ID: {item.id.substring(0, 12)}
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={(e) => handleDelete(item.id, e)}
                      aria-label={`Delete session ${item.filename}`}
                      className="rounded-md p-1.5 text-ink-subtle transition-colors hover:bg-danger-soft hover:text-danger"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>

                    <ArrowRight className="h-4 w-4 text-ink-subtle transition-colors group-hover:text-accent" />
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Footer */}
      <div className="flex items-center justify-between border-t border-line px-6 py-4 text-xs">
        <span className="text-ink-muted">
          Relational persistence stores capture metrics, firewall rule state, and AI audit logs.
        </span>
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg border border-line bg-surface px-4 py-1.5 text-xs font-medium text-ink transition-colors hover:bg-surface-raised"
        >
          Close
        </button>
      </div>
    </DialogShell>
  );
};
