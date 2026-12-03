"""
Pure-Python Deep Packet Inspection (DPI) Core Engine.

Replaces the legacy C++ `Packet_analyzer` subprocess with an in-process,
zero-copy-oriented, 5-tuple sharded DPI engine supporting PCAP I/O,
L2-L4 dissection, TLS SNI / HTTP Host / DNS / QUIC extraction,
application classification, and stateful firewall rule enforcement.
"""

from app.engine.types import (
    AppType,
    ConnectionState,
    DPIStats,
    EngineResult,
    FiveTuple,
    FlowEntry,
    PacketAction,
    ParsedPacket,
    RawPacket,
    ThreadStats,
    five_tuple_hash,
)
from app.engine.pipeline import DPIEngine

__all__ = [
    "AppType",
    "ConnectionState",
    "DPIEngine",
    "DPIStats",
    "EngineResult",
    "FiveTuple",
    "FlowEntry",
    "PacketAction",
    "ParsedPacket",
    "RawPacket",
    "ThreadStats",
    "five_tuple_hash",
]
