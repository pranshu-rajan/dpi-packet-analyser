from __future__ import annotations

import struct
from typing import List, Optional

from app.engine.types import (
    EtherType,
    FiveTuple,
    ParsedPacket,
    ProtocolNumber,
    RawPacket,
    TCPFlags,
    int_to_ip_str,
    ip_bytes_to_int,
)

_ETH_TYPE_STRUCT = struct.Struct(">H")
_IPV4_TOTAL_LEN_STRUCT = struct.Struct(">H")
_TCP_PORTS_SEQ_WIN_STRUCT = struct.Struct(">HHIIBBH")
_UDP_HDR_STRUCT = struct.Struct(">HHHH")


def format_mac(raw_bytes: bytes | memoryview) -> str:
    return ":".join(f"{b:02x}" for b in raw_bytes)


def tcp_flags_to_string(flags: int) -> str:
    names: List[str] = []
    if flags & TCPFlags.SYN:
        names.append("SYN")
    if flags & TCPFlags.ACK:
        names.append("ACK")
    if flags & TCPFlags.FIN:
        names.append("FIN")
    if flags & TCPFlags.RST:
        names.append("RST")
    if flags & TCPFlags.PSH:
        names.append("PSH")
    if flags & TCPFlags.URG:
        names.append("URG")
    return " ".join(names)


def parse_packet(raw: RawPacket) -> Optional[ParsedPacket]:
    """
    Zero-copy-oriented L2/L3/L4 parser for Ethernet -> IPv4/IPv6 -> TCP/UDP/ICMP frames.
    Returns None only if the frame is shorter than a 14-byte Ethernet header.
    """
    data = raw.data
    raw_len = len(data)
    if raw_len < 14:
        return None

    mv = memoryview(data)
    dst_mac = format_mac(mv[0:6])
    src_mac = format_mac(mv[6:12])
    ether_type = _ETH_TYPE_STRUCT.unpack_from(mv, 12)[0]

    parsed = ParsedPacket(
        packet_id=raw.packet_id,
        ts_sec=raw.ts_sec,
        ts_usec=raw.ts_usec,
        orig_len=raw.orig_len,
        raw_len=raw_len,
        src_mac=src_mac,
        dst_mac=dst_mac,
        ether_type=ether_type,
        payload_offset=14,
        payload_length=max(0, raw_len - 14),
    )

    if ether_type == EtherType.IPV4 and raw_len >= 34:
        ip_offset = 14
        ver_ihl = mv[ip_offset]
        version = (ver_ihl >> 4) & 0x0F
        ihl = (ver_ihl & 0x0F) * 4
        if version != 4 or ihl < 20 or ip_offset + ihl > raw_len:
            return parsed

        ip_total_len = _IPV4_TOTAL_LEN_STRUCT.unpack_from(mv, ip_offset + 2)[0]
        ttl = mv[ip_offset + 8]
        proto_num = mv[ip_offset + 9]
        src_ip_int = ip_bytes_to_int(mv[ip_offset + 12 : ip_offset + 16])
        dst_ip_int = ip_bytes_to_int(mv[ip_offset + 16 : ip_offset + 20])
        src_ip = int_to_ip_str(src_ip_int)
        dst_ip = int_to_ip_str(dst_ip_int)

        parsed.has_ip = True
        parsed.ip_version = 4
        parsed.ip_ihl = ihl
        parsed.ip_total_length = ip_total_len
        parsed.ttl = ttl
        parsed.protocol_num = proto_num
        parsed.src_ip_int = src_ip_int
        parsed.dst_ip_int = dst_ip_int
        parsed.src_ip = src_ip
        parsed.dst_ip = dst_ip

        transport_offset = ip_offset + ihl
        parsed.payload_offset = transport_offset
        parsed.payload_length = max(0, raw_len - transport_offset)

        if proto_num == ProtocolNumber.TCP:
            parsed.protocol_name = "TCP"
            if raw_len >= transport_offset + 20:
                src_port, dst_port, seq, ack, off_byte, flags, window = _TCP_PORTS_SEQ_WIN_STRUCT.unpack_from(
                    mv, transport_offset
                )
                tcp_hdr_len = ((off_byte >> 4) & 0x0F) * 4
                if tcp_hdr_len >= 20 and transport_offset + tcp_hdr_len <= raw_len:
                    parsed.has_tcp = True
                    parsed.src_port = src_port
                    parsed.dst_port = dst_port
                    parsed.seq_number = seq
                    parsed.ack_number = ack
                    parsed.tcp_header_len = tcp_hdr_len
                    parsed.tcp_flags = flags
                    parsed.tcp_window = window
                    parsed.payload_offset = transport_offset + tcp_hdr_len
                    parsed.payload_length = max(0, raw_len - parsed.payload_offset)
                    parsed.tuple = FiveTuple(
                        src_ip=src_ip_int,
                        dst_ip=dst_ip_int,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=ProtocolNumber.TCP,
                    )
        elif proto_num == ProtocolNumber.UDP:
            parsed.protocol_name = "UDP"
            if raw_len >= transport_offset + 8:
                src_port, dst_port, udp_len, _ = _UDP_HDR_STRUCT.unpack_from(mv, transport_offset)
                parsed.has_udp = True
                parsed.src_port = src_port
                parsed.dst_port = dst_port
                parsed.udp_length = udp_len
                parsed.payload_offset = transport_offset + 8
                parsed.payload_length = max(0, raw_len - parsed.payload_offset)
                parsed.tuple = FiveTuple(
                    src_ip=src_ip_int,
                    dst_ip=dst_ip_int,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=ProtocolNumber.UDP,
                )
        elif proto_num == ProtocolNumber.ICMP:
            parsed.protocol_name = "ICMP"
        else:
            parsed.protocol_name = f"IP({proto_num})"

    elif ether_type == EtherType.IPV6:
        parsed.protocol_name = "IPv6"
    elif ether_type == EtherType.ARP:
        parsed.protocol_name = "ARP"

    return parsed
