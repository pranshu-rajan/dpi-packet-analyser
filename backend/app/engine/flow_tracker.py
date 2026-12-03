from __future__ import annotations

from typing import Dict, Tuple

from app.engine.classifier import sni_to_app_type
from app.engine.extractors import (
    extract_dns_query,
    extract_http_host,
    extract_quic_sni,
    extract_tls_sni,
)
from app.engine.rules import RuleEngine
from app.engine.types import (
    AppType,
    ConnectionState,
    FiveTuple,
    FlowEntry,
    ParsedPacket,
    ProtocolNumber,
    TCPFlags,
)


def update_tcp_state(flow: FlowEntry, tcp_flags: int) -> None:
    if tcp_flags & TCPFlags.SYN:
        if tcp_flags & TCPFlags.ACK:
            flow.syn_ack_seen = True
        else:
            flow.syn_seen = True

    if flow.syn_seen and flow.syn_ack_seen and (tcp_flags & TCPFlags.ACK):
        if flow.state == ConnectionState.NEW:
            flow.state = ConnectionState.ESTABLISHED

    if tcp_flags & TCPFlags.FIN:
        flow.fin_seen = True

    if tcp_flags & TCPFlags.RST or (flow.fin_seen and (tcp_flags & TCPFlags.ACK)):
        flow.state = ConnectionState.CLOSED


def classify_flow(pkt: ParsedPacket, raw_data: bytes, flow: FlowEntry) -> None:
    """
    Classifies a flow using L7 payload extractors (TLS SNI, HTTP Host, DNS, QUIC)
    with port-based fallback while leaving port-only matches open for later L7 upgrade.
    """
    payload_len = pkt.payload_length
    payload_mv = memoryview(raw_data)[pkt.payload_offset :] if payload_len > 0 else memoryview(b"")

    # 1. TLS Client Hello SNI (port 443 or TLS handshake on any TCP port)
    if pkt.has_tcp and payload_len > 5 and (pkt.dst_port == 443 or payload_mv[0] == 0x16):
        sni = extract_tls_sni(payload_mv)
        if sni:
            flow.sni = sni
            flow.app_type = sni_to_app_type(sni)
            flow.classified = True
            flow.state = ConnectionState.CLASSIFIED
            return

    # 2. HTTP Host header (port 80 or HTTP method prefix)
    if pkt.has_tcp and payload_len > 10 and (pkt.dst_port == 80 or pkt.src_port == 80 or payload_mv[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD")):
        host = extract_http_host(payload_mv)
        if host:
            flow.sni = host
            flow.app_type = sni_to_app_type(host)
            flow.classified = True
            flow.state = ConnectionState.CLASSIFIED
            return

    # 3. DNS (port 53)
    if pkt.dst_port == 53 or pkt.src_port == 53:
        domain = extract_dns_query(payload_mv) if payload_len >= 13 else None
        if domain:
            flow.sni = domain
        flow.app_type = AppType.DNS
        flow.classified = True
        flow.state = ConnectionState.CLASSIFIED
        return

    # 4. QUIC (UDP port 443)
    if pkt.has_udp and (pkt.dst_port == 443 or pkt.src_port == 443):
        quic_sni = extract_quic_sni(payload_mv) if payload_len >= 55 else None
        if quic_sni:
            flow.sni = quic_sni
            flow.app_type = sni_to_app_type(quic_sni)
            flow.classified = True
            flow.state = ConnectionState.CLASSIFIED
            return
        flow.app_type = AppType.QUIC
        return

    # 5. Port-based fallback (not marked classified; later L7 packet may upgrade)
    if pkt.dst_port == 443 or pkt.src_port == 443:
        flow.app_type = AppType.HTTPS
    elif pkt.dst_port == 80 or pkt.src_port == 80:
        flow.app_type = AppType.HTTP


class FastPathShard:
    """
    Isolated per-shard flow tracker & rule evaluator.
    Mirrors the C++ FastPath worker model with zero cross-shard locking.
    """

    def __init__(self, shard_id: int, rule_engine: RuleEngine) -> None:
        self.shard_id = shard_id
        self.rule_engine = rule_engine
        self.flows: Dict[FiveTuple, FlowEntry] = {}
        self.processed: int = 0
        self.forwarded: int = 0
        self.dropped: int = 0
        self.app_counts: Dict[str, int] = {}
        self.detected_snis: Dict[str, str] = {}

    def process_packet(self, pkt: ParsedPacket, raw_data: bytes) -> Tuple[bool, AppType, str]:
        """
        Processes a single parsed IP/TCP/UDP packet in stream order.
        Returns (is_dropped, app_type, sni).
        """
        assert pkt.tuple is not None
        self.processed += 1

        ft = pkt.tuple
        flow = self.flows.get(ft)
        if flow is None:
            flow = FlowEntry(tuple=ft)
            self.flows[ft] = flow

        flow.packets += 1
        flow.bytes += pkt.raw_len

        if pkt.has_tcp:
            update_tcp_state(flow, pkt.tcp_flags)

        if not flow.classified:
            classify_flow(pkt, raw_data, flow)

        if not flow.blocked:
            if self.rule_engine.is_blocked(
                src_ip_int=ft.src_ip,
                dst_ip_int=ft.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                app_type=flow.app_type,
                sni=flow.sni,
            ):
                flow.blocked = True
                flow.state = ConnectionState.BLOCKED

        app_name = flow.app_type.value
        self.app_counts[app_name] = self.app_counts.get(app_name, 0) + 1
        if flow.sni:
            existing_app = self.detected_snis.get(flow.sni)
            if existing_app is None or (existing_app == AppType.DNS.value and app_name != AppType.DNS.value):
                self.detected_snis[flow.sni] = app_name

        if flow.blocked:
            self.dropped += 1
        else:
            self.forwarded += 1

        return flow.blocked, flow.app_type, flow.sni
