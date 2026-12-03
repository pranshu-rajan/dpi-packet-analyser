from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator, Optional

from app.engine.types import RawPacket

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_NS_MAGIC_LE = 0xA1B23C4D
PCAP_NS_MAGIC_BE = 0x4D3CB2A1

VALID_PCAP_MAGICS = {
    PCAP_MAGIC_LE,
    PCAP_MAGIC_BE,
    PCAP_NS_MAGIC_LE,
    PCAP_NS_MAGIC_BE,
}

MAX_PACKET_LEN = 1_048_576  # 1 MB sanity guard


@dataclass(frozen=True, slots=True)
class PcapGlobalHeader:
    magic_number: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int
    endian: str
    raw_bytes: bytes


def read_global_header(stream: BinaryIO) -> Optional[PcapGlobalHeader]:
    """Reads and validates the 24-byte PCAP global header."""
    ghdr = stream.read(24)
    if len(ghdr) < 24:
        return None

    magic_le = struct.unpack("<I", ghdr[:4])[0]
    if magic_le in (PCAP_MAGIC_LE, PCAP_NS_MAGIC_LE):
        endian = "<"
    elif magic_le in (PCAP_MAGIC_BE, PCAP_NS_MAGIC_BE):
        endian = ">"
    else:
        return None

    magic, ver_maj, ver_min, thiszone, sigfigs, snaplen, network = struct.unpack(
        f"{endian}IHHiIII", ghdr
    )
    return PcapGlobalHeader(
        magic_number=magic,
        version_major=ver_maj,
        version_minor=ver_min,
        thiszone=thiszone,
        sigfigs=sigfigs,
        snaplen=snaplen,
        network=network,
        endian=endian,
        raw_bytes=ghdr,
    )


class PcapReader:
    """Streaming binary PCAP file reader supporting little and big endian captures."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._file: Optional[BinaryIO] = None
        self.global_header: Optional[PcapGlobalHeader] = None

    def __enter__(self) -> PcapReader:
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def open(self) -> PcapGlobalHeader:
        self.close()
        self._file = open(self.path, "rb")
        ghdr = read_global_header(self._file)
        if ghdr is None:
            self.close()
            raise ValueError(f"Invalid or truncated PCAP global header in {self.path}")
        self.global_header = ghdr
        return ghdr

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def packets(self) -> Iterator[RawPacket]:
        if self._file is None or self.global_header is None:
            raise RuntimeError("PcapReader must be opened before iterating packets.")

        pkt_hdr_struct = struct.Struct(f"{self.global_header.endian}IIII")
        read = self._file.read
        unpack = pkt_hdr_struct.unpack

        pkt_id = 0
        while True:
            phdr = read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = unpack(phdr)
            if incl_len > MAX_PACKET_LEN:
                break
            data = read(incl_len)
            if len(data) < incl_len:
                break
            pkt_id += 1
            yield RawPacket(
                packet_id=pkt_id,
                ts_sec=ts_sec,
                ts_usec=ts_usec,
                orig_len=orig_len,
                data=data,
            )


class PcapWriter:
    """Streaming binary PCAP file writer preserving source global header endianness."""

    def __init__(self, path: Path, global_header: PcapGlobalHeader) -> None:
        self.path = Path(path)
        self.global_header = global_header
        self._pkt_hdr_struct = struct.Struct(f"{global_header.endian}IIII")
        self._file: Optional[BinaryIO] = None

    def __enter__(self) -> PcapWriter:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = open(self.path, "wb")
        self._file.write(self.global_header.raw_bytes)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def write_packet(self, ts_sec: int, ts_usec: int, data: bytes, orig_len: Optional[int] = None) -> None:
        if self._file is None:
            raise RuntimeError("PcapWriter is not open.")
        incl_len = len(data)
        actual_orig = orig_len if orig_len is not None else incl_len
        self._file.write(self._pkt_hdr_struct.pack(ts_sec, ts_usec, incl_len, actual_orig))
        self._file.write(data)

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
