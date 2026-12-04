'use client';

import React, { useState } from 'react';
import { X, Plus, Trash2, Sliders, Sparkles, Check } from 'lucide-react';
import { FilterRule } from '@/types';
import { getRulePresets } from '@/lib/api';
import { DialogShell } from './ui/DialogShell';

interface RuleManagerModalProps {
  isOpen: boolean;
  onClose: () => void;
  rules: FilterRule[];
  onSaveAndApply: (updatedRules: FilterRule[]) => void;
  loading: boolean;
}

const COMMON_APPS = [
  'YouTube',
  'TikTok',
  'Netflix',
  'Facebook',
  'Twitter/X',
  'Instagram',
  'Discord',
  'Telegram',
  'Spotify',
  'Zoom',
  'Apple',
  'Amazon',
  'GitHub',
  'Microsoft',
];

export const RuleManagerModal: React.FC<RuleManagerModalProps> = ({
  isOpen,
  onClose,
  rules: initialRules,
  onSaveAndApply,
  loading,
}) => {
  const [rules, setRules] = useState<FilterRule[]>(initialRules);
  const [ruleType, setRuleType] = useState<'ip' | 'app' | 'domain' | 'port'>('app');
  const [ruleValue, setRuleValue] = useState<string>('YouTube');
  const [ruleAction, setRuleAction] = useState<'drop' | 'alert'>('drop');
  const [ruleDesc, setRuleDesc] = useState<string>('');
  const [formError, setFormError] = useState<string | null>(null);

  const handleAddRule = () => {
    const val = ruleValue.trim();
    if (!val) {
      setFormError('Please enter a target value for this rule.');
      return;
    }

    if (ruleType === 'port') {
      const port = Number(val);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        setFormError('Port must be a number between 1 and 65535.');
        return;
      }
    }

    setFormError(null);
    const newRule: FilterRule = {
      id: `rule-${Date.now()}`,
      type: ruleType,
      value: val,
      action: ruleAction,
      enabled: true,
      description: ruleDesc.trim() || `${ruleAction === 'alert' ? 'Alert on' : 'Block'} ${ruleType.toUpperCase()}: ${val}`,
    };
    setRules([...rules, newRule]);
    setRuleDesc('');
    if (ruleType !== 'app') setRuleValue('');
  };

  const handleToggleRule = (id: string) => {
    setRules(rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  };

  const handleDeleteRule = (id: string) => {
    setRules(rules.filter((r) => r.id !== id));
  };

  const handleLoadPresets = async () => {
    try {
      const presets = await getRulePresets();
      const existingKeys = new Set(rules.map((r) => `${r.type}:${r.value.toLowerCase()}`));
      const newItems = presets.filter((p) => !existingKeys.has(`${p.type}:${p.value.toLowerCase()}`));
      setRules([...rules, ...newItems]);
    } catch (err) {
      console.error('Failed to load presets:', err);
    }
  };

  return (
    <DialogShell isOpen={isOpen} onClose={onClose} titleId="rule-manager-title" maxWidthClass="max-w-2xl">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-line px-6 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-warning-soft text-warning">
            <Sliders className="h-4.5 w-4.5" />
          </div>
          <div>
            <h2 id="rule-manager-title" className="text-base font-semibold text-ink">
              Layer-7 Firewall &amp; DPI Policy Rules
            </h2>
            <p className="text-xs text-ink-muted">
              Configure rules enforced by the Python multi-shard engine and persisted in PostgreSQL.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close rule manager"
          className="rounded-lg p-1.5 text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink"
        >
          <X className="h-4.5 w-4.5" />
        </button>
      </div>

      {/* Body */}
      <div className="flex-1 space-y-5 overflow-y-auto p-6">
        {/* Rule Creator */}
        <div className="space-y-3 rounded-xl border border-line bg-surface-raised/60 p-4">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
            Add Containment Rule
          </span>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <div>
              <label htmlFor="rule-type-select" className="mb-1 block text-[11px] text-ink-muted">
                Target Type
              </label>
              <select
                id="rule-type-select"
                value={ruleType}
                onChange={(e) => {
                  const t = e.target.value as 'ip' | 'app' | 'domain' | 'port';
                  setRuleType(t);
                  setFormError(null);
                  setRuleValue(t === 'app' ? 'YouTube' : '');
                }}
                className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
              >
                <option value="app">Application</option>
                <option value="domain">Domain / Wildcard</option>
                <option value="ip">IPv4 Address</option>
                <option value="port">TCP / UDP Port</option>
              </select>
            </div>

            <div>
              <label htmlFor="rule-value-input" className="mb-1 block text-[11px] text-ink-muted">
                Target Value
              </label>
              {ruleType === 'app' ? (
                <select
                  id="rule-value-input"
                  value={ruleValue}
                  onChange={(e) => setRuleValue(e.target.value)}
                  className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
                >
                  {COMMON_APPS.map((app) => (
                    <option key={app} value={app}>
                      {app}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id="rule-value-input"
                  type="text"
                  placeholder={
                    ruleType === 'ip'
                      ? '192.168.1.50'
                      : ruleType === 'port'
                      ? '443'
                      : '*.tiktok.com'
                  }
                  value={ruleValue}
                  onChange={(e) => setRuleValue(e.target.value)}
                  className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 font-mono text-xs text-ink placeholder-ink-subtle focus:border-accent focus:outline-none"
                />
              )}
            </div>

            <div>
              <label htmlFor="rule-action-select" className="mb-1 block text-[11px] text-ink-muted">
                Action
              </label>
              <select
                id="rule-action-select"
                value={ruleAction}
                onChange={(e) => setRuleAction(e.target.value as 'drop' | 'alert')}
                className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
              >
                <option value="drop">Drop Packet</option>
                <option value="alert">Alert Only</option>
              </select>
            </div>

            <div>
              <label htmlFor="rule-reason-input" className="mb-1 block text-[11px] text-ink-muted">
                Reason (Optional)
              </label>
              <input
                id="rule-reason-input"
                type="text"
                placeholder="Compliance policy..."
                value={ruleDesc}
                onChange={(e) => setRuleDesc(e.target.value)}
                className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink placeholder-ink-subtle focus:border-accent focus:outline-none"
              />
            </div>
          </div>

          {formError && <p className="text-[11px] font-medium text-danger">{formError}</p>}

          <div className="flex justify-end">
            <button
              type="button"
              onClick={handleAddRule}
              className="inline-flex items-center gap-1.5 rounded-lg border border-accent/40 bg-accent-soft px-3 py-1.5 text-xs font-semibold text-accent transition-opacity hover:opacity-90"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Add Rule</span>
            </button>
          </div>
        </div>

        {/* Active Rules List */}
        <div className="space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-ink tabular-nums">
              Configured Policy Rules ({rules.length})
            </span>
            <button
              type="button"
              onClick={handleLoadPresets}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
            >
              <Sparkles className="h-3 w-3" />
              <span>Load Security Presets</span>
            </button>
          </div>

          <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
            {rules.length === 0 ? (
              <div className="rounded-xl border border-dashed border-line py-8 text-center text-xs text-ink-muted">
                No active rules. Add a rule above or load presets to begin filtering packets.
              </div>
            ) : (
              rules.map((r) => (
                <div
                  key={r.id}
                  className={`flex items-center justify-between gap-3 rounded-xl border p-3 text-xs transition-colors ${
                    r.enabled
                      ? 'border-line-strong bg-surface-raised/70'
                      : 'border-line bg-surface opacity-70'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={r.enabled}
                      aria-label={`Toggle rule ${r.value}`}
                      onClick={() => handleToggleRule(r.id)}
                      className={`flex h-5 w-9 shrink-0 items-center rounded-full px-0.5 transition-colors ${
                        r.enabled ? 'justify-end bg-accent' : 'justify-start bg-line-strong'
                      }`}
                    >
                      <span className="h-4 w-4 rounded-full bg-white shadow-xs" />
                    </button>

                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-ink-muted">
                          {r.type}
                        </span>
                        <span className="truncate font-mono font-semibold text-ink">{r.value}</span>
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                            r.action === 'alert'
                              ? 'bg-warning-soft text-warning'
                              : 'bg-danger-soft text-danger'
                          }`}
                        >
                          {r.action || 'drop'}
                        </span>
                      </div>
                      {r.description && (
                        <p className="mt-0.5 truncate text-[11px] text-ink-muted">{r.description}</p>
                      )}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleDeleteRule(r.id)}
                    aria-label={`Delete rule ${r.value}`}
                    className="rounded-md p-1.5 text-ink-subtle transition-colors hover:bg-danger-soft hover:text-danger"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="flex items-center justify-end gap-2 border-t border-line px-6 py-4">
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg border border-line bg-surface px-4 py-2 text-xs font-medium text-ink transition-colors hover:bg-surface-raised"
        >
          Cancel
        </button>
        <button
          type="button"
          disabled={loading}
          onClick={() => onSaveAndApply(rules)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-accent-ink transition-opacity hover:opacity-90 disabled:opacity-50"
        >
          <Check className="h-3.5 w-3.5" />
          <span>{loading ? 'Applying...' : 'Save & Refilter Capture'}</span>
        </button>
      </div>
    </DialogShell>
  );
};
