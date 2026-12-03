from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

from app.engine.extractors import (
    extract_dns_query,
    extract_http_host,
    extract_quic_sni,
    extract_tls_sni,
)
from app.engine.flow_tracker import classify_flow
from app.engine.parser import parse_packet, tcp_flags_to_string
from app.engine.pcap_io import PcapReader
from app.engine.rules import RuleEngine
from app.engine.types import AppType, FiveTuple, FlowEntry, ParsedPacket
from app.models.schemas import PacketSummary, PacketDetail, HexDumpLine, FilterRule


def generate_hex_dump(data: bytes) -> List[HexDumpLine]:
    """Generates standard Wireshark / hexdump formatted lines."""
    lines: List[HexDumpLine] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        offset = f"{i:04x}"
        hex_parts = [f"{b:02x}" for b in chunk]
        hex_str = " ".join(hex_parts).ljust(48)
        ascii_chars = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(HexDumpLine(offset=offset, hex=hex_str, ascii=ascii_chars))
    return lines


def _build_packet_summary(
    pkt: ParsedPacket,
    raw_data: bytes,
    app_name: str,
    sni_found: Optional[str],
    status: str,
) -> PacketSummary:
    flags_str = tcp_flags_to_string(pkt.tcp_flags) if pkt.has_tcp else ""

    if pkt.has_tcp:
        if sni_found and pkt.dst_port == 443:
            info_desc = f"TLS Client Hello [SNI: {sni_found}]"
        elif sni_found and (pkt.dst_port == 80 or pkt.src_port == 80):
            info_desc = f"HTTP Request [Host: {sni_found}]"
        elif pkt.dst_port == 443 or pkt.src_port == 443:
            info_desc = f"HTTPS Data [{pkt.src_port} -> {pkt.dst_port}] {flags_str}".strip()
        elif pkt.dst_port == 80 or pkt.src_port == 80:
            info_desc = f"HTTP Traffic [{pkt.src_port} -> {pkt.dst_port}] {flags_str}".strip()
        else:
            info_desc = f"TCP Flow [{pkt.src_port} -> {pkt.dst_port}] {flags_str}".strip()
    elif pkt.has_udp:
        if pkt.dst_port == 53 or pkt.src_port == 53:
            info_desc = f"Standard DNS Query: {sni_found}" if sni_found else "DNS Protocol Message"
        elif pkt.dst_port == 443 or pkt.src_port == 443:
            info_desc = f"QUIC SNI: {sni_found}" if sni_found else "QUIC / UDP Payload"
        else:
            info_desc = f"UDP Datagram [{pkt.src_port} -> {pkt.dst_port}]"
    elif pkt.protocol_name == "ICMP":
        info_desc = "ICMP Control Message"
    else:
        info_desc = f"{pkt.protocol_name} Frame"

    return PacketSummary(
        id=pkt.packet_id,
        timestamp=pkt.ts_sec + (pkt.ts_usec / 1_000_000.0),
        timestamp_str=f"{pkt.ts_sec}.{pkt.ts_usec:06d}",
        length=pkt.orig_len,
        src_mac=pkt.src_mac,
        dst_mac=pkt.dst_mac,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        protocol=pkt.protocol_name,
        app=app_name,
        sni=sni_found,
        flags=flags_str,
        status=status,
        info=info_desc,
    )


class PacketInspectorService:
    @staticmethod
    def parse_pcap_packets(
        pcap_path: Path,
        rules: Optional[List[FilterRule]] = None,
        limit: int = 500,
        offset: int = 0,
        protocol_filter: Optional[str] = None,
        search_query: Optional[str] = None,
    ) -> Tuple[List[PacketSummary], int]:
        """
        Parses PCAP file using the unified Python DPI engine and returns
        paginated PacketSummary objects along with total matched count.
        """
        if not pcap_path.exists():
            return [], 0

        rule_engine = RuleEngine(rules)
        flows: Dict[FiveTuple, FlowEntry] = {}
        packets: List[PacketSummary] = []
        total_matched = 0

        try:
            with PcapReader(pcap_path) as reader:
                for raw in reader.packets():
                    pkt = parse_packet(raw)
                    if pkt is None:
                        continue

                    app_name = pkt.protocol_name
                    sni_found: Optional[str] = None
                    blocked = False

                    if pkt.tuple is not None:
                        flow = flows.get(pkt.tuple)
                        if flow is None:
                            flow = FlowEntry(tuple=pkt.tuple)
                            flows[pkt.tuple] = flow

                        if not flow.classified:
                            classify_flow(pkt, raw.data, flow)

                        if not flow.blocked:
                            if rule_engine.is_blocked(
                                src_ip_int=pkt.src_ip_int,
                                dst_ip_int=pkt.dst_ip_int,
                                src_port=pkt.src_port,
                                dst_port=pkt.dst_port,
                                app_type=flow.app_type,
                                sni=flow.sni,
                            ):
                                flow.blocked = True

                        app_name = flow.app_type.value if flow.app_type != AppType.UNKNOWN else pkt.protocol_name
                        sni_found = flow.sni or None
                        blocked = flow.blocked
                    else:
                        if pkt.protocol_name == "ICMP":
                            app_name = "ICMP"
                        blocked = rule_engine.is_blocked(
                            src_ip_int=pkt.src_ip_int,
                            dst_ip_int=pkt.dst_ip_int,
                            src_port=pkt.src_port,
                            dst_port=pkt.dst_port,
                            app_type=AppType.UNKNOWN,
                            sni="",
                        )

                    status = "dropped" if blocked else "forwarded"
                    summary = _build_packet_summary(pkt, raw.data, app_name, sni_found, status)

                    if protocol_filter and pkt.protocol_name.lower() != protocol_filter.lower():
                        continue

                    if search_query:
                        q = search_query.lower()
                        matched = (
                            q in summary.src_ip
                            or q in summary.dst_ip
                            or (summary.sni and q in summary.sni.lower())
                            or q in summary.app.lower()
                            or q in summary.info.lower()
                        )
                        if not matched:
                            continue

                    total_matched += 1
                    if total_matched > offset and len(packets) < limit:
                        packets.append(summary)
        except ValueError:
            return [], 0

        return packets, total_matched

    @staticmethod
    def get_packet_detail(
        pcap_path: Path,
        packet_id: int,
        rules: Optional[List[FilterRule]] = None,
    ) -> Optional[PacketDetail]:
        """
        Retrieves detailed layer dissection and synchronized hex dump for a specific packet ID.
        Tracks flow state up to the target packet so flow-level app & block status match engine telemetry.
        """
        if not pcap_path.exists():
            return None

        rule_engine = RuleEngine(rules)
        flows: Dict[FiveTuple, FlowEntry] = {}

        try:
            with PcapReader(pcap_path) as reader:
                for raw in reader.packets():
                    pkt = parse_packet(raw)
                    if pkt is None:
                        continue

                    flow: Optional[FlowEntry] = None
                    if pkt.tuple is not None:
                        flow = flows.get(pkt.tuple)
                        if flow is None:
                            flow = FlowEntry(tuple=pkt.tuple)
                            flows[pkt.tuple] = flow
                        if not flow.classified:
                            classify_flow(pkt, raw.data, flow)
                        if not flow.blocked and rule_engine.is_blocked(
                            src_ip_int=pkt.src_ip_int,
                            dst_ip_int=pkt.dst_ip_int,
                            src_port=pkt.src_port,
                            dst_port=pkt.dst_port,
                            app_type=flow.app_type,
                            sni=flow.sni,
                        ):
                            flow.blocked = True

                    if raw.packet_id != packet_id:
                        continue

                    eth_type_name = (
                        "IPv4"
                        if pkt.ether_type == 0x0800
                        else ("IPv6" if pkt.ether_type == 0x86DD else ("ARP" if pkt.ether_type == 0x0806 else "Unknown"))
                    )
                    layers: Dict[str, Any] = {
                        "frame": {
                            "packet_id": packet_id,
                            "captured_len": pkt.raw_len,
                            "original_len": pkt.orig_len,
                            "timestamp_sec": pkt.ts_sec,
                            "timestamp_usec": pkt.ts_usec,
                        },
                        "ethernet": {
                            "destination_mac": pkt.dst_mac,
                            "source_mac": pkt.src_mac,
                            "type_hex": f"0x{pkt.ether_type:04x}",
                            "type_name": eth_type_name,
                        },
                    }

                    if pkt.has_ip:
                        layers["ipv4"] = {
                            "version": pkt.ip_version,
                            "header_length": pkt.ip_ihl,
                            "total_length": pkt.ip_total_length,
                            "ttl": pkt.ttl,
                            "protocol_num": pkt.protocol_num,
                            "protocol_name": pkt.protocol_name,
                            "source_ip": pkt.src_ip,
                            "destination_ip": pkt.dst_ip,
                        }

                    payload = memoryview(raw.data)[pkt.payload_offset :] if pkt.payload_length > 0 else memoryview(b"")
                    sni = flow.sni if (flow and flow.sni) else None

                    if pkt.has_tcp:
                        layers["tcp"] = {
                            "source_port": pkt.src_port,
                            "destination_port": pkt.dst_port,
                            "sequence_number": pkt.seq_number,
                            "acknowledgment_number": pkt.ack_number,
                            "header_length": pkt.tcp_header_len,
                            "flags_byte": f"0x{pkt.tcp_flags:02x}",
                            "window_size": pkt.tcp_window,
                        }
                        pkt_sni = extract_tls_sni(payload) if pkt.payload_length > 5 else None
                        pkt_host = extract_http_host(payload) if pkt.payload_length > 10 else None
                        if pkt_sni:
                            sni = pkt_sni
                            layers["tls"] = {
                                "handshake_type": "Client Hello",
                                "server_name_indication": pkt_sni,
                            }
                        elif pkt_host:
                            sni = pkt_host
                            layers["http"] = {"host": pkt_host}
                    elif pkt.has_udp:
                        layers["udp"] = {
                            "source_port": pkt.src_port,
                            "destination_port": pkt.dst_port,
                            "length": pkt.udp_length,
                        }
                        if pkt.dst_port == 53 or pkt.src_port == 53:
                            dns_q = extract_dns_query(payload) if pkt.payload_length >= 13 else None
                            if dns_q:
                                sni = dns_q
                                layers["dns"] = {"query": dns_q}
                        elif pkt.dst_port == 443 or pkt.src_port == 443:
                            quic_sni = extract_quic_sni(payload) if pkt.payload_length >= 55 else None
                            if quic_sni:
                                sni = quic_sni
                                layers["quic"] = {"server_name_indication": quic_sni}

                    app_name = (
                        flow.app_type.value
                        if (flow and flow.app_type != AppType.UNKNOWN)
                        else pkt.protocol_name
                    )
                    status = "dropped" if (flow and flow.blocked) else "forwarded"
                    summary = _build_packet_summary(pkt, raw.data, app_name, sni, status)

                    return PacketDetail(
                        summary=summary,
                        layers=layers,
                        hex_dump=generate_hex_dump(raw.data),
                        raw_len=pkt.raw_len,
                    )
        except ValueError:
            return None

        return None
