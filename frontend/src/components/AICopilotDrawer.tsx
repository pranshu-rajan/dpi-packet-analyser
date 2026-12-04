'use client';

import React, { useState, useRef, useEffect } from 'react';
import {
  Bot,
  X,
  Send,
  Sparkles,
  Shield,
  ArrowRight,
  RefreshCw,
  CheckCircle2,
  RotateCcw,
} from 'lucide-react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { ChatMessage, FilterRule, AnalysisResponse } from '@/types';
import { streamChatResponse, getChatHistory } from '@/lib/api';
import { DialogShell } from './ui/DialogShell';

interface AICopilotDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  analysis: AnalysisResponse | null;
  onApplySuggestedRule: (rule: FilterRule) => void;
  pendingPrompt?: string | null;
  onPendingPromptConsumed?: () => void;
}

const DEFAULT_PROMPTS = [
  'Audit this capture for security threats',
  'List all extracted SNI domains and hosts',
  'Recommend firewall rules for policy control',
  'Explain how TLS SNI extraction works without decryption',
];

const DEFAULT_GREETING: ChatMessage = {
  role: 'assistant',
  content:
    'Hello! I am **NetCopilot**, your Deep Packet Inspection & Network Security analyst.\n\n' +
    'I have live context on your active PCAP capture. Ask me to investigate TLS SNI hostnames, explain threats, or suggest one-click firewall rules.',
};

export const AICopilotDrawer: React.FC<AICopilotDrawerProps> = ({
  isOpen,
  onClose,
  analysis,
  onApplySuggestedRule,
  pendingPrompt,
  onPendingPromptConsumed,
}) => {
  const [messages, setMessages] = useState<ChatMessage[]>([DEFAULT_GREETING]);
  const [input, setInput] = useState('');
  const [isStreaming, setIsStreaming] = useState(false);
  const chatBottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (isOpen && analysis?.analysis_id) {
      let active = true;
      getChatHistory(analysis.analysis_id)
        .then((history) => {
          if (!active) return;
          if (history && history.length > 0) {
            setMessages(history);
          } else {
            setMessages([DEFAULT_GREETING]);
          }
        })
        .catch((err) => {
          console.warn('Could not fetch chat history from DB:', err);
        });
      return () => {
        active = false;
      };
    }
  }, [isOpen, analysis?.analysis_id]);

  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isStreaming]);

  const handleSend = async (customQuery?: string) => {
    const query = (customQuery || input).trim();
    if (!query || isStreaming) return;

    setInput('');
    const userMsg: ChatMessage = { role: 'user', content: query };
    const assistantMsg: ChatMessage = { role: 'assistant', content: '' };

    const updatedMessages = [...messages, userMsg];
    setMessages([...updatedMessages, assistantMsg]);
    setIsStreaming(true);

    let accumulatedContent = '';

    await streamChatResponse(
      updatedMessages,
      analysis?.analysis_id,
      (token: string) => {
        accumulatedContent += token;
        setMessages((prev) => {
          const next = [...prev];
          next[next.length - 1] = {
            role: 'assistant',
            content: accumulatedContent,
          };
          return next;
        });
      },
      () => setIsStreaming(false),
      (err: string) => {
        setIsStreaming(false);
        setMessages((prev) => {
          const next = [...prev];
          next[next.length - 1] = {
            role: 'assistant',
            content: `${next[next.length - 1].content}\n\n*(Error: ${err})*`,
          };
          return next;
        });
      }
    );
  };

  useEffect(() => {
    if (isOpen && pendingPrompt && !isStreaming) {
      const prompt = pendingPrompt;
      onPendingPromptConsumed?.();
      const timer = window.setTimeout(() => void handleSend(prompt), 50);
      return () => window.clearTimeout(timer);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, pendingPrompt]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void handleSend();
    }
  };

  const isRuleAlreadyActive = (rule: FilterRule) =>
    Boolean(
      analysis?.active_rules.some(
        (r) =>
          r.enabled &&
          r.type.toLowerCase() === rule.type.toLowerCase() &&
          r.value.toLowerCase() === rule.value.toLowerCase()
      )
    );

  const parseContentWithRules = (content: string) => {
    const ruleRegex = /\[SUGGEST_RULE:([^:]+):([^:]+):([^\]]+)\]/g;
    const parts: Array<
      | { type: 'text'; text: string }
      | { type: 'rule'; rule: FilterRule }
    > = [];
    let lastIndex = 0;
    let match;

    while ((match = ruleRegex.exec(content)) !== null) {
      if (match.index > lastIndex) {
        parts.push({ type: 'text', text: content.substring(lastIndex, match.index) });
      }
      const [, rType, rVal, rReason] = match;
      parts.push({
        type: 'rule',
        rule: {
          id: `rule-ai-${match.index}-${rVal}`,
          type: rType.toLowerCase() as 'ip' | 'app' | 'domain' | 'port',
          value: rVal.trim(),
          enabled: true,
          description: rReason.trim(),
        },
      });
      lastIndex = match.index + match[0].length;
    }

    if (lastIndex < content.length) {
      parts.push({ type: 'text', text: content.substring(lastIndex) });
    }

    return parts;
  };

  return (
    <DialogShell
      isOpen={isOpen}
      onClose={onClose}
      titleId="copilot-drawer-title"
      variant="drawer"
    >
      {/* Header */}
      <div className="flex items-center justify-between border-b border-line px-4 py-3.5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-soft text-accent">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 id="copilot-drawer-title" className="text-sm font-semibold text-ink">
                NetCopilot AI
              </h2>
              {analysis && (
                <span className="max-w-[130px] truncate rounded border border-line bg-surface-raised px-1.5 py-0.5 font-mono text-[10px] text-ink-muted">
                  {analysis.filename}
                </span>
              )}
            </div>
            <p className="text-[11px] text-ink-muted">Telemetry-grounded security analyst</p>
          </div>
        </div>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setMessages([DEFAULT_GREETING])}
            disabled={isStreaming}
            title="Clear conversation view"
            aria-label="Reset chat view"
            className="rounded-lg p-1.5 text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink disabled:opacity-40"
          >
            <RotateCcw className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close NetCopilot drawer"
            className="rounded-lg p-1.5 text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink"
          >
            <X className="h-4.5 w-4.5" />
          </button>
        </div>
      </div>

      {/* Messages */}
      <div className="flex-1 space-y-4 overflow-y-auto bg-canvas/50 p-4 text-xs">
        {messages.map((msg, idx) => {
          const isUser = msg.role === 'user';
          const parts = parseContentWithRules(msg.content);

          return (
            <div key={idx} className={`flex ${isUser ? 'justify-end' : 'justify-start'}`}>
              <div
                className={`max-w-[90%] rounded-xl p-3.5 leading-relaxed ${
                  isUser
                    ? 'rounded-br-none bg-accent text-accent-ink'
                    : 'rounded-bl-none border border-line bg-surface text-ink'
                }`}
              >
                {parts.map((part, pIdx) => {
                  if (part.type === 'text') {
                    return (
                      <div key={pIdx} className="space-y-2 text-xs">
                        <ReactMarkdown
                          remarkPlugins={[remarkGfm]}
                          components={{
                            table: ({ children }) => (
                              <div className="my-2 overflow-x-auto rounded-lg border border-line bg-canvas">
                                <table className="w-full border-collapse font-mono text-[11px]">
                                  {children}
                                </table>
                              </div>
                            ),
                            thead: ({ children }) => (
                              <thead className="border-b border-line bg-surface-raised text-accent">
                                {children}
                              </thead>
                            ),
                            th: ({ children }) => (
                              <th className="px-2 py-1.5 text-left font-semibold">{children}</th>
                            ),
                            td: ({ children }) => (
                              <td className="border-t border-line px-2 py-1 text-ink-muted">
                                {children}
                              </td>
                            ),
                            h1: ({ children }) => (
                              <h1 className="mt-2 mb-1 border-b border-line pb-1 text-sm font-bold text-ink">
                                {children}
                              </h1>
                            ),
                            h2: ({ children }) => (
                              <h2 className="mt-2 mb-1 text-sm font-bold text-accent">{children}</h2>
                            ),
                            h3: ({ children }) => (
                              <h3 className="mt-2 mb-0.5 text-xs font-bold text-accent">{children}</h3>
                            ),
                            h4: ({ children }) => (
                              <h4 className="mt-1.5 mb-0.5 text-xs font-bold text-warning">
                                {children}
                              </h4>
                            ),
                            ul: ({ children }) => (
                              <ul className="my-1 list-disc space-y-1 pl-4">{children}</ul>
                            ),
                            ol: ({ children }) => (
                              <ol className="my-1 list-decimal space-y-1 pl-4">{children}</ol>
                            ),
                            li: ({ children }) => <li className="leading-normal">{children}</li>,
                            p: ({ children }) => <p className="my-1 leading-relaxed">{children}</p>,
                            code: ({ children }) => (
                              <code className="rounded border border-line bg-surface-raised px-1 py-0.5 font-mono text-[11px] text-accent">
                                {children}
                              </code>
                            ),
                            hr: () => <hr className="my-2 border-line" />,
                          }}
                        >
                          {part.text}
                        </ReactMarkdown>
                      </div>
                    );
                  } else if (part.type === 'rule') {
                    const rule = part.rule;
                    const alreadyApplied = isRuleAlreadyActive(rule);
                    return (
                      <div
                        key={pIdx}
                        className="my-2 space-y-1.5 rounded-xl border border-accent/35 bg-accent-soft p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 font-semibold text-accent">
                            <Shield className="h-3.5 w-3.5" />
                            <span>Suggested Firewall Rule</span>
                          </span>
                          <span className="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[9px] uppercase text-ink-muted">
                            {rule.type}
                          </span>
                        </div>
                        <p className="text-[11px] text-ink">
                          Target: <code className="font-mono font-bold">{rule.value}</code>
                        </p>
                        {rule.description && (
                          <p className="text-[10px] text-ink-muted">{rule.description}</p>
                        )}
                        {alreadyApplied ? (
                          <div className="mt-1 flex w-full items-center justify-center gap-1.5 rounded-lg border border-success/30 bg-success-soft py-1.5 text-[11px] font-semibold text-success">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>Active in Firewall</span>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onApplySuggestedRule(rule)}
                            className="mt-1 flex w-full items-center justify-center gap-1.5 rounded-lg bg-accent py-1.5 text-[11px] font-semibold text-accent-ink transition-opacity hover:opacity-90"
                          >
                            <span>Apply Rule &amp; Refilter</span>
                            <ArrowRight className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    );
                  }
                  return null;
                })}
              </div>
            </div>
          );
        })}

        {isStreaming && (
          <div className="flex items-center gap-2 font-mono text-xs text-accent">
            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            <span>Streaming telemetry analysis...</span>
          </div>
        )}

        <div ref={chatBottomRef} />
      </div>

      {/* Prompt Chips */}
      <div className="border-t border-line bg-surface p-3">
        <div className="mb-2 flex items-center gap-1 text-[10px] text-ink-muted">
          <Sparkles className="h-3 w-3 text-accent" />
          <span>Quick Investigations:</span>
        </div>
        <div className="flex gap-1.5 overflow-x-auto pb-1">
          {DEFAULT_PROMPTS.map((prompt, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => void handleSend(prompt)}
              disabled={isStreaming}
              className="whitespace-nowrap rounded-md border border-line bg-surface-raised px-2.5 py-1 text-[10px] text-ink-muted transition-colors hover:border-accent/50 hover:text-ink disabled:opacity-50"
            >
              {prompt}
            </button>
          ))}
        </div>
      </div>

      {/* Input */}
      <div className="border-t border-line bg-surface p-3">
        <div className="relative">
          <textarea
            rows={2}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Ask about SNIs, flows, threats, or rules (Enter to send)..."
            disabled={isStreaming}
            className="w-full resize-none rounded-xl border border-line bg-surface-raised p-3 pr-11 text-xs text-ink placeholder-ink-subtle focus:border-accent focus:outline-none"
          />
          <button
            type="button"
            onClick={() => void handleSend()}
            disabled={!input.trim() || isStreaming}
            aria-label="Send message"
            className="absolute bottom-3 right-2.5 rounded-lg bg-accent p-1.5 text-accent-ink transition-opacity hover:opacity-90 disabled:opacity-40"
          >
            <Send className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </DialogShell>
  );
};
