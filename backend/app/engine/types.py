from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class AppType(str, Enum):
    """Application classification categories extracted via L7 inspection."""

    UNKNOWN = "Unknown"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    TLS = "TLS"
    QUIC = "QUIC"
    GOOGLE = "Google"
    FACEBOOK = "Facebook"
    YOUTUBE = "YouTube"
    TWITTER = "Twitter/X"
    INSTAGRAM = "Instagram"
    NETFLIX = "Netflix"
    AMAZON = "Amazon"
    MICROSOFT = "Microsoft"
    APPLE = "Apple"
    WHATSAPP = "WhatsApp"
    TELEGRAM = "Telegram"
    TIKTOK = "TikTok"
    SPOTIFY = "Spotify"
    ZOOM = "Zoom"
    DISCORD = "Discord"
    GITHUB = "GitHub"
    CLOUDFLARE = "Cloudflare"


class ConnectionState(str, Enum):
    NEW = "NEW"
    ESTABLISHED = "ESTABLISHED"
    CLASSIFIED = "CLASSIFIED"
    BLOCKED = "BLOCKED"
    CLOSED = "CLOSED"


class PacketAction(str, Enum):
    FORWARD = "FORWARD"
    DROP = "DROP"
    INSPECT = "INSPECT"
    LOG_ONLY = "LOG_ONLY"


class TCPFlags:
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


class ProtocolNumber:
    ICMP = 1
    TCP = 6
    UDP = 17


class EtherType:
    IPV4 = 0x0800
    ARP = 0x0806
    IPV6 = 0x86DD


@dataclass(frozen=True, slots=True)
class FiveTuple:
    """Uniquely identifies a unidirectional network flow."""

    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    protocol: int

    def reverse(self) -> FiveTuple:
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol,
        )

    def to_string(self) -> str:
        proto = "TCP" if self.protocol == 6 else ("UDP" if self.protocol == 17 else str(self.protocol))
        return f"{int_to_ip_str(self.src_ip)}:{self.src_port} -> {int_to_ip_str(self.dst_ip)}:{self.dst_port} ({proto})"


def five_tuple_hash(ft: FiveTuple) -> int:
    """
    Deterministic, process-independent 5-tuple hash for consistent
    Load Balancer and Fast Path shard routing.
    """
    h = 0x811C9DC5
    for val in (ft.src_ip, ft.dst_ip, ft.src_port, ft.dst_port, ft.protocol):
        h ^= val & 0xFFFFFFFF
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def ip_bytes_to_int(raw: bytes | memoryview) -> int:
    """Converts 4 big-endian IPv4 bytes into a 32-bit unsigned integer."""
    return (raw[0] << 24) | (raw[1] << 16) | (raw[2] << 8) | raw[3]


def int_to_ip_str(ip: int) -> str:
    """Formats a 32-bit unsigned integer (network byte order) as dotted IPv4."""
    return f"{(ip >> 24) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 8) & 0xFF}.{ip & 0xFF}"


def ip_str_to_int(ip_str: str) -> Optional[int]:
    """Parses a dotted IPv4 string into a 32-bit unsigned integer, or None if invalid."""
    parts = ip_str.strip().split(".")
    if len(parts) != 4:
        return None
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return None
    if any(o < 0 or o > 255 for o in octets):
        return None
    return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]


@dataclass(slots=True)
class RawPacket:
    packet_id: int
    ts_sec: int
    ts_usec: int
    orig_len: int
    data: bytes


@dataclass(slots=True)
class ParsedPacket:
    packet_id: int
    ts_sec: int
    ts_usec: int
    orig_len: int
    raw_len: int
    src_mac: str
    dst_mac: str
    ether_type: int
    has_ip: bool = False
    ip_version: int = 0
    ip_ihl: int = 0
    ip_total_length: int = 0
    ttl: int = 0
    protocol_num: int = 0
    protocol_name: str = "Ethernet"
    src_ip_int: int = 0
    dst_ip_int: int = 0
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    has_tcp: bool = False
    has_udp: bool = False
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    seq_number: int = 0
    ack_number: int = 0
    tcp_header_len: int = 0
    tcp_flags: int = 0
    tcp_window: int = 0
    udp_length: int = 0
    payload_offset: int = 0
    payload_length: int = 0
    tuple: Optional[FiveTuple] = None


@dataclass(slots=True)
class FlowEntry:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False
    classified: bool = False
    state: ConnectionState = ConnectionState.NEW
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False


@dataclass(slots=True)
class DPIStats:
    total_packets: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    forwarded: int = 0
    dropped: int = 0
    app_counts: Dict[str, int] = field(default_factory=dict)
    detected_snis: Dict[str, str] = field(default_factory=dict)
    rule_hits: Dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class ThreadStats:
    lbs: List[Dict[str, int]] = field(default_factory=list)
    fps: List[Dict[str, int]] = field(default_factory=list)


@dataclass(slots=True)
class EngineResult:
    stats: DPIStats
    thread_stats: ThreadStats
    duration_ms: float
    throughput_mbps: float
    applications: List[Dict[str, object]]
    detected_snis: List[Dict[str, str]]
    packet_decisions: List[Dict[str, object]] = field(default_factory=list)
