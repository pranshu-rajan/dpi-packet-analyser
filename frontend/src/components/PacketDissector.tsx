'use client';

import React, { useState, useEffect, useMemo } from 'react';
import {
  Search,
  Terminal,
  ChevronRight,
  ChevronDown,
  Copy,
  Check,
  X,
  ChevronLeft,
} from 'lucide-react';
import { PacketSummary, PacketDetail } from '@/types';
import { getPackets, getPacketDetail } from '@/lib/api';

type LayerKey = 'frame' | 'ethernet' | 'ipv4' | 'transport' | 'payload';

interface ByteRange {
  start: number;
  end: number;
  label: string;
}

interface PacketDissectorProps {
  analysisId?: string;
  refreshKey?: string;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
  statusFilter: 'ALL' | 'FORWARDED' | 'DROPPED';
  onStatusFilterChange: (status: 'ALL' | 'FORWARDED' | 'DROPPED') => void;
  onClearExternalFilters?: () => void;
}

const PAGE_SIZE = 100;

export const PacketDissector: React.FC<PacketDissectorProps> = ({
  analysisId,
  refreshKey,
  searchQuery,
  onSearchQueryChange,
  statusFilter,
  onStatusFilterChange,
  onClearExternalFilters,
}) => {
  const [packets, setPackets] = useState<PacketSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [listLoading, setListLoading] = useState(false);

  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<PacketDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Filters
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [draftSearch, setDraftSearch] = useState<string>(searchQuery);
  const [copiedHex, setCopiedHex] = useState(false);

  // Synchronized Layer-to-Hex Highlighting & Collapsible Tree
  const [activeLayer, setActiveLayer] = useState<LayerKey | null>(null);
  const [expandedLayers, setExpandedLayers] = useState<Record<LayerKey, boolean>>({
    frame: true,
    ethernet: true,
    ipv4: true,
    transport: true,
    payload: true,
  });

  // Sync draft search when parent cross-filter changes
  const [prevExternalSearch, setPrevExternalSearch] = useState(searchQuery);
  if (searchQuery !== prevExternalSearch) {
    setPrevExternalSearch(searchQuery);
    setDraftSearch(searchQuery);
    setOffset(0);
  }

  const handleSelectPacket = async (pktId: number) => {
    setSelectedId(pktId);
    setActiveLayer(null);
    setDetailLoading(true);
    try {
      const data = await getPacketDetail(pktId, analysisId);
      setDetail(data);
    } catch (err) {
      console.error('Failed to load packet detail:', err);
    } finally {
      setDetailLoading(false);
    }
  };

  const fetchPacketList = async (targetOffset = offset, targetSearch = searchQuery) => {
    setListLoading(true);
    try {
      const data = await getPackets({
        analysisId,
        limit: PAGE_SIZE,
        offset: targetOffset,
        protocol: protocolFilter !== 'ALL' ? protocolFilter : undefined,
        search: targetSearch.trim() || undefined,
      });
      setPackets(data.packets);
      setTotal(data.total);

      if (data.packets.length > 0) {
        const stillVisible = selectedId !== null && data.packets.some((p) => p.id === selectedId);
        const targetId = stillVisible ? selectedId : data.packets[0].id;
        void handleSelectPacket(targetId);
      } else {
        setSelectedId(null);
        setDetail(null);
      }
    } catch (err) {
      console.error('Failed to load packets:', err);
    } finally {
      setListLoading(false);
    }
  };

  useEffect(() => {
    const timer = window.setTimeout(() => void fetchPacketList(offset, searchQuery), 0);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [analysisId, refreshKey, protocolFilter, offset, searchQuery]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setOffset(0);
    onSearchQueryChange(draftSearch);
  };

  const handleResetFilters = () => {
    setProtocolFilter('ALL');
    setDraftSearch('');
    setOffset(0);
    onStatusFilterChange('ALL');
    onSearchQueryChange('');
    onClearExternalFilters?.();
  };

  const filteredPackets = useMemo(() => {
    if (statusFilter === 'ALL') return packets;
    return packets.filter((p) => p.status.toUpperCase() === statusFilter);
  }, [packets, statusFilter]);

  const handleTableKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (filteredPackets.length === 0) return;
    const currentIndex = filteredPackets.findIndex((p) => p.id === selectedId);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = filteredPackets[Math.min(filteredPackets.length - 1, currentIndex + 1)];
      if (next) void handleSelectPacket(next.id);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = filteredPackets[Math.max(0, currentIndex - 1)];
      if (prev) void handleSelectPacket(prev.id);
    }
  };

  const layerByteRanges = useMemo<Record<LayerKey, ByteRange | null>>(() => {
    if (!detail) {
      return { frame: null, ethernet: null, ipv4: null, transport: null, payload: null };
    }
    const rawLen = detail.raw_len;
    const ethEnd = Math.min(14, rawLen);
    const ipHdrLen = Number(detail.layers.ipv4?.header_length || 20);
    const ipEnd = detail.layers.ipv4 ? Math.min(ethEnd + ipHdrLen, rawLen) : ethEnd;

    let transportEnd = ipEnd;
    let transportLabel = 'Transport Header';
    if (detail.layers.tcp) {
      const tcpHdrLen = Number(detail.layers.tcp.header_length || 20);
      transportEnd = Math.min(ipEnd + tcpHdrLen, rawLen);
      transportLabel = `TCP Header (${tcpHdrLen}B)`;
    } else if (detail.layers.udp) {
      transportEnd = Math.min(ipEnd + 8, rawLen);
      transportLabel = 'UDP Header (8B)';
    }

    return {
      frame: { start: 0, end: rawLen, label: `Full Frame (${rawLen}B)` },
      ethernet: { start: 0, end: ethEnd, label: 'Ethernet II (14B)' },
      ipv4: detail.layers.ipv4
        ? { start: ethEnd, end: ipEnd, label: `IPv4 Header (${ipEnd - ethEnd}B)` }
        : null,
      transport:
        detail.layers.tcp || detail.layers.udp
          ? { start: ipEnd, end: transportEnd, label: transportLabel }
          : null,
      payload:
        transportEnd < rawLen
          ? {
              start: transportEnd,
              end: rawLen,
              label: `L7 Payload (${rawLen - transportEnd}B)`,
            }
          : null,
    };
  }, [detail]);

  const activeRange = activeLayer ? layerByteRanges[activeLayer] : null;

  const toggleLayerExpand = (key: LayerKey) => {
    setExpandedLayers((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const copyHexDump = () => {
    if (!detail) return;
    const text = detail.hex_dump.map((l) => `${l.offset}  ${l.hex}  ${l.ascii}`).join('\n');
    navigator.clipboard.writeText(text);
    setCopiedHex(true);
    setTimeout(() => setCopiedHex(false), 2000);
  };

  const hasAnyFilter =
    protocolFilter !== 'ALL' || statusFilter !== 'ALL' || searchQuery.trim().length > 0;

  return (
    <section
      id="dissector-section"
      aria-label="Wireshark packet dissector and byte inspector"
      className="overflow-hidden rounded-2xl border border-line bg-surface"
    >
      {/* 1. Header & Search Bar */}
      <div className="space-y-3 border-b border-line p-4 sm:p-5">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink sm:text-base">
              <Terminal className="h-4 w-4 text-accent" />
              <span>Packet Dissector &amp; Byte Inspector</span>
            </h2>
            <p className="text-xs text-ink-muted">
              Select a packet (or use <kbd className="rounded border border-line bg-surface-raised px-1 font-mono text-[10px]">↑</kbd>{' '}
              <kbd className="rounded border border-line bg-surface-raised px-1 font-mono text-[10px]">↓</kbd> keys) and hover any layer to highlight its bytes.
            </p>
          </div>

          <form onSubmit={handleSearchSubmit} className="flex items-center gap-2">
            <div className="relative flex-1 sm:flex-initial">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-ink-subtle" />
              <input
                type="text"
                placeholder="Search IP, SNI, or app..."
                value={draftSearch}
                onChange={(e) => setDraftSearch(e.target.value)}
                className="w-full rounded-lg border border-line bg-surface-raised py-1.5 pl-8 pr-3 text-xs text-ink placeholder-ink-subtle focus:border-accent focus:outline-none sm:w-60"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg border border-line bg-surface-raised px-3 py-1.5 text-xs font-medium text-ink transition-colors hover:border-line-strong"
            >
              Filter
            </button>
            {hasAnyFilter && (
              <button
                type="button"
                onClick={handleResetFilters}
                className="inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1.5 text-xs text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink"
                title="Clear all packet filters"
              >
                <X className="h-3.5 w-3.5" />
                <span>Clear</span>
              </button>
            )}
          </form>
        </div>

        {/* Filter Pills & Pagination Summary */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2.5">
          <div className="flex flex-wrap items-center gap-1 text-xs">
            <span className="mr-1 text-[11px] text-ink-muted">Protocol:</span>
            {['ALL', 'TCP', 'UDP', 'DNS', 'HTTPS', 'HTTP'].map((proto) => (
              <button
                key={proto}
                type="button"
                onClick={() => {
                  setOffset(0);
                  setProtocolFilter(proto);
                }}
                className={`rounded-md px-2 py-0.5 font-mono text-[11px] transition-colors ${
                  protocolFilter === proto
                    ? 'border border-accent/40 bg-accent-soft font-semibold text-accent'
                    : 'text-ink-muted hover:bg-surface-raised hover:text-ink'
                }`}
              >
                {proto}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-[11px] text-ink-muted">Status:</span>
            {(['ALL', 'FORWARDED', 'DROPPED'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => onStatusFilterChange(st)}
                className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition-colors ${
                  statusFilter === st
                    ? st === 'DROPPED'
                      ? 'border border-danger/40 bg-danger-soft text-danger'
                      : st === 'FORWARDED'
                      ? 'border border-success/40 bg-success-soft text-success'
                      : 'border border-accent/40 bg-accent-soft text-accent'
                    : 'text-ink-muted hover:bg-surface-raised hover:text-ink'
                }`}
              >
                {st}
              </button>
            ))}

            <span className="ml-2 font-mono text-[11px] text-ink-muted tabular-nums">
              {total === 0
                ? '0 packets'
                : `${offset + 1}–${Math.min(offset + filteredPackets.length, total)} of ${total}`}
            </span>

            {total > PAGE_SIZE && (
              <div className="ml-1 inline-flex items-center gap-1">
                <button
                  type="button"
                  disabled={offset === 0 || listLoading}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                  className="rounded border border-line p-1 text-ink-muted hover:bg-surface-raised hover:text-ink disabled:opacity-40"
                  aria-label="Previous packet page"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  disabled={offset + PAGE_SIZE >= total || listLoading}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                  className="rounded border border-line p-1 text-ink-muted hover:bg-surface-raised hover:text-ink disabled:opacity-40"
                  aria-label="Next packet page"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 2. Packet Table */}
      <div
        tabIndex={0}
        onKeyDown={handleTableKeyDown}
        aria-label="Captured packets table"
        className="h-64 overflow-y-auto border-b border-line bg-canvas/50 focus:outline-none"
      >
        {filteredPackets.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 text-xs text-ink-muted">
            <p>{listLoading ? 'Loading packets...' : 'No packets match the active filters.'}</p>
            {hasAnyFilter && !listLoading && (
              <button
                type="button"
                onClick={handleResetFilters}
                className="rounded-md border border-line bg-surface px-3 py-1 text-xs font-medium text-ink hover:bg-surface-raised"
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          <table className="w-full text-left font-mono text-xs tabular-nums">
            <thead className="sticky top-0 z-10 border-b border-line bg-surface-raised text-[11px] text-ink-muted">
              <tr>
                <th className="w-12 px-3 py-2">#</th>
                <th className="w-28 px-3 py-2">Time (s)</th>
                <th className="px-3 py-2">Source</th>
                <th className="px-3 py-2">Destination</th>
                <th className="w-16 px-3 py-2">Proto</th>
                <th className="w-28 px-3 py-2">Application</th>
                <th className="w-40 px-3 py-2">Domain / SNI</th>
                <th className="w-20 px-3 py-2">Status</th>
                <th className="px-3 py-2">Info</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {filteredPackets.map((p) => {
                const isSelected = selectedId === p.id;
                return (
                  <tr
                    key={p.id}
                    aria-selected={isSelected}
                    onClick={() => void handleSelectPacket(p.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-accent-soft text-ink'
                        : 'text-ink-muted hover:bg-surface-raised/80 hover:text-ink'
                    }`}
                  >
                    <td className="px-3 py-1.5 font-semibold text-ink">{p.id}</td>
                    <td className="px-3 py-1.5">{p.timestamp_str}</td>
                    <td className="max-w-[160px] truncate px-3 py-1.5" title={`${p.src_ip}:${p.src_port || ''}`}>
                      {p.src_ip}
                      {p.src_port ? `:${p.src_port}` : ''}
                    </td>
                    <td className="max-w-[160px] truncate px-3 py-1.5" title={`${p.dst_ip}:${p.dst_port || ''}`}>
                      {p.dst_ip}
                      {p.dst_port ? `:${p.dst_port}` : ''}
                    </td>
                    <td className="px-3 py-1.5">
                      <span className="rounded border border-line bg-surface px-1.5 py-0.5 text-[10px] text-ink">
                        {p.protocol}
                      </span>
                    </td>
                    <td className="max-w-[120px] truncate px-3 py-1.5 font-semibold text-accent">
                      {p.app}
                    </td>
                    <td className="max-w-[170px] truncate px-3 py-1.5 text-ink" title={p.sni || '-'}>
                      {p.sni || '—'}
                    </td>
                    <td className="px-3 py-1.5">
                      {p.status === 'dropped' ? (
                        <span className="rounded border border-danger/30 bg-danger-soft px-1.5 py-0.5 text-[10px] font-bold text-danger">
                          DROP
                        </span>
                      ) : (
                        <span className="rounded border border-success/30 bg-success-soft px-1.5 py-0.5 text-[10px] font-bold text-success">
                          FWD
                        </span>
                      )}
                    </td>
                    <td className="max-w-[260px] truncate px-3 py-1.5" title={p.info}>
                      {p.info}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* 3. Dual-Pane Dissection + Synchronized Byte-Range Hex Dump */}
      <div className="grid grid-cols-1 divide-y divide-line lg:grid-cols-2 lg:divide-x lg:divide-y-0">
        {/* Left Pane: Collapsible Protocol Layers */}
        <div className="space-y-3 p-4 sm:p-5">
          <div className="flex items-center justify-between border-b border-line pb-2">
            <h3 className="flex items-center gap-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-ink">
              <ChevronRight className="h-3.5 w-3.5 text-accent" />
              <span>Protocol Tree (Packet #{selectedId || '—'})</span>
            </h3>
            {detail && (
              <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                {detail.raw_len} bytes
              </span>
            )}
          </div>

          {detailLoading ? (
            <div className="py-12 text-center text-xs text-ink-muted">Dissecting packet headers...</div>
          ) : detail ? (
            <div className="max-h-72 space-y-2 overflow-y-auto pr-1 font-mono text-xs">
              {/* Frame */}
              <div
                onMouseEnter={() => setActiveLayer('frame')}
                onMouseLeave={() => setActiveLayer(null)}
                className={`rounded-lg border p-2.5 transition-colors ${
                  activeLayer === 'frame'
                    ? 'border-accent bg-accent-soft/60'
                    : 'border-line bg-surface-raised/60'
                }`}
              >
                <button
                  type="button"
                  onClick={() => toggleLayerExpand('frame')}
                  className="flex w-full items-center justify-between text-left font-semibold text-accent"
                >
                  <span>Frame #{detail.summary.id}</span>
                  {expandedLayers.frame ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                </button>
                {expandedLayers.frame && (
                  <div className="mt-1.5 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-ink-muted">
                    <div>
                      Captured: <span className="text-ink">{detail.layers.frame?.captured_len} B</span>
                    </div>
                    <div>
                      Epoch: <span className="text-ink">{detail.layers.frame?.timestamp_sec}s</span>
                    </div>
                  </div>
                )}
              </div>

              {/* Ethernet II */}
              {detail.layers.ethernet && (
                <div
                  onMouseEnter={() => setActiveLayer('ethernet')}
                  onMouseLeave={() => setActiveLayer(null)}
                  className={`rounded-lg border p-2.5 transition-colors ${
                    activeLayer === 'ethernet'
                      ? 'border-accent bg-accent-soft/60'
                      : 'border-line bg-surface-raised/60'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => toggleLayerExpand('ethernet')}
                    className="flex w-full items-center justify-between text-left font-semibold text-accent"
                  >
                    <span>Ethernet II (bytes 0–13)</span>
                    {expandedLayers.ethernet ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  </button>
                  {expandedLayers.ethernet && (
                    <div className="mt-1.5 grid grid-cols-1 gap-y-1 text-[11px] text-ink-muted sm:grid-cols-2 sm:gap-x-4">
                      <div>
                        Src MAC: <span className="text-ink">{detail.layers.ethernet.source_mac}</span>
                      </div>
                      <div>
                        Dst MAC: <span className="text-ink">{detail.layers.ethernet.destination_mac}</span>
                      </div>
                      <div>
                        EtherType:{' '}
                        <span className="text-ink">
                          {detail.layers.ethernet.type_name} ({detail.layers.ethernet.type_hex})
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* IPv4 */}
              {detail.layers.ipv4 && (
                <div
                  onMouseEnter={() => setActiveLayer('ipv4')}
                  onMouseLeave={() => setActiveLayer(null)}
                  className={`rounded-lg border p-2.5 transition-colors ${
                    activeLayer === 'ipv4'
                      ? 'border-accent bg-accent-soft/60'
                      : 'border-line bg-surface-raised/60'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => toggleLayerExpand('ipv4')}
                    className="flex w-full items-center justify-between text-left font-semibold text-accent"
                  >
                    <span>
                      IPv4 (bytes 14–{13 + Number(detail.layers.ipv4.header_length || 20)})
                    </span>
                    {expandedLayers.ipv4 ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  </button>
                  {expandedLayers.ipv4 && (
                    <div className="mt-1.5 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-ink-muted">
                      <div>
                        Src IP: <span className="text-ink">{detail.layers.ipv4.source_ip}</span>
                      </div>
                      <div>
                        Dst IP: <span className="text-ink">{detail.layers.ipv4.destination_ip}</span>
                      </div>
                      <div>
                        TTL: <span className="text-ink">{detail.layers.ipv4.ttl}</span>
                      </div>
                      <div>
                        Proto:{' '}
                        <span className="text-ink">
                          {detail.layers.ipv4.protocol_name} ({detail.layers.ipv4.protocol_num})
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* TCP / UDP */}
              {(detail.layers.tcp || detail.layers.udp) && (
                <div
                  onMouseEnter={() => setActiveLayer('transport')}
                  onMouseLeave={() => setActiveLayer(null)}
                  className={`rounded-lg border p-2.5 transition-colors ${
                    activeLayer === 'transport'
                      ? 'border-accent bg-accent-soft/60'
                      : 'border-line bg-surface-raised/60'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => toggleLayerExpand('transport')}
                    className="flex w-full items-center justify-between text-left font-semibold text-accent"
                  >
                    <span>
                      {detail.layers.tcp ? 'Transmission Control Protocol (TCP)' : 'User Datagram Protocol (UDP)'}
                    </span>
                    {expandedLayers.transport ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  </button>
                  {expandedLayers.transport && detail.layers.tcp && (
                    <div className="mt-1.5 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-ink-muted">
                      <div>
                        Src Port: <span className="text-ink">{detail.layers.tcp.source_port}</span>
                      </div>
                      <div>
                        Dst Port: <span className="text-ink">{detail.layers.tcp.destination_port}</span>
                      </div>
                      <div>
                        Seq: <span className="text-ink">{detail.layers.tcp.sequence_number}</span>
                      </div>
                      <div>
                        Ack: <span className="text-ink">{detail.layers.tcp.acknowledgment_number}</span>
                      </div>
                      <div>
                        Flags: <span className="text-warning">{detail.summary.flags || detail.layers.tcp.flags_byte}</span>
                      </div>
                      <div>
                        Window: <span className="text-ink">{detail.layers.tcp.window_size}</span>
                      </div>
                    </div>
                  )}
                  {expandedLayers.transport && detail.layers.udp && (
                    <div className="mt-1.5 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-ink-muted">
                      <div>
                        Src Port: <span className="text-ink">{detail.layers.udp.source_port}</span>
                      </div>
                      <div>
                        Dst Port: <span className="text-ink">{detail.layers.udp.destination_port}</span>
                      </div>
                      <div>
                        Length: <span className="text-ink">{detail.layers.udp.length} B</span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* L7 Payload (TLS / HTTP / DNS / QUIC) */}
              {(detail.layers.tls || detail.layers.http || detail.layers.dns || detail.layers.quic) && (
                <div
                  onMouseEnter={() => setActiveLayer('payload')}
                  onMouseLeave={() => setActiveLayer(null)}
                  className={`rounded-lg border p-2.5 transition-colors ${
                    activeLayer === 'payload'
                      ? 'border-accent bg-accent-soft'
                      : 'border-accent/35 bg-accent-soft/40'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => toggleLayerExpand('payload')}
                    className="flex w-full items-center justify-between text-left font-semibold text-accent"
                  >
                    <span>Layer-7 Application Payload (DPI)</span>
                    {expandedLayers.payload ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  </button>
                  {expandedLayers.payload && (
                    <div className="mt-1.5 space-y-1 text-[11px] text-ink-muted">
                      {detail.layers.tls && (
                        <>
                          <div>
                            Handshake: <span className="text-success">{detail.layers.tls.handshake_type}</span>
                          </div>
                          <div>
                            TLS SNI:{' '}
                            <span className="font-bold text-ink">{detail.layers.tls.server_name_indication}</span>
                          </div>
                        </>
                      )}
                      {detail.layers.http && (
                        <div>
                          HTTP Host: <span className="font-bold text-warning">{detail.layers.http.host}</span>
                        </div>
                      )}
                      {detail.layers.dns && (
                        <div>
                          DNS Query: <span className="font-bold text-ink">{detail.layers.dns.query}</span>
                        </div>
                      )}
                      {detail.layers.quic && (
                        <div>
                          QUIC SNI: <span className="font-bold text-ink">{detail.layers.quic.server_name_indication}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-ink-muted">
              Select a packet above to inspect its dissected protocol headers.
            </div>
          )}
        </div>

        {/* Right Pane: Byte-Synchronized Hex & ASCII Viewer */}
        <div className="space-y-3 p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-2">
            <div className="flex items-center gap-2">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-ink">
                Hex &amp; ASCII Stream
              </h3>
              {activeRange && (
                <span className="rounded border border-accent/40 bg-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-accent">
                  {activeRange.label}
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={copyHexDump}
              disabled={!detail}
              className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-raised px-2 py-1 text-[11px] text-ink-muted transition-colors hover:text-ink disabled:opacity-40"
            >
              {copiedHex ? <Check className="h-3 w-3 text-success" /> : <Copy className="h-3 w-3" />}
              <span>{copiedHex ? 'Copied' : 'Copy Hex'}</span>
            </button>
          </div>

          {detailLoading ? (
            <div className="py-12 text-center text-xs text-ink-muted">Rendering byte stream...</div>
          ) : detail ? (
            <div className="max-h-72 overflow-x-auto rounded-lg border border-line bg-canvas p-3 font-mono text-xs">
              <div className="space-y-1">
                {detail.hex_dump.map((line, rowIdx) => {
                  const rowStart = Number.parseInt(line.offset, 16) || rowIdx * 16;
                  const hexBytes = line.hex.trimEnd().split(/\s+/).filter(Boolean);
                  const asciiChars = line.ascii.split('');

                  return (
                    <div key={line.offset} className="flex items-center gap-3 leading-5">
                      <span className="w-10 shrink-0 select-none text-ink-subtle">
                        {line.offset}
                      </span>

                      <div className="flex shrink-0 gap-1">
                        {Array.from({ length: 16 }).map((_, colIdx) => {
                          const byteHex = hexBytes[colIdx];
                          if (!byteHex) {
                            return (
                              <span key={colIdx} className="inline-block w-[18px] select-none">
                                {'  '}
                              </span>
                            );
                          }
                          const absByte = rowStart + colIdx;
                          const isHighlighted =
                            activeRange !== null &&
                            absByte >= activeRange.start &&
                            absByte < activeRange.end;

                          return (
                            <span
                              key={colIdx}
                              className={`inline-block w-[18px] rounded-xs text-center ${
                                isHighlighted
                                  ? 'bg-accent text-accent-ink font-semibold'
                                  : 'text-ink'
                              }`}
                            >
                              {byteHex}
                            </span>
                          );
                        })}
                      </div>

                      <div className="flex shrink-0 border-l border-line pl-2">
                        {asciiChars.map((ch, colIdx) => {
                          const absByte = rowStart + colIdx;
                          const isHighlighted =
                            activeRange !== null &&
                            absByte >= activeRange.start &&
                            absByte < activeRange.end;

                          return (
                            <span
                              key={colIdx}
                              className={
                                isHighlighted
                                  ? 'rounded-xs bg-accent text-accent-ink font-semibold'
                                  : 'text-ink-muted'
                              }
                            >
                              {ch}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-ink-muted">
              Select a packet to inspect raw hexadecimal bytes.
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
