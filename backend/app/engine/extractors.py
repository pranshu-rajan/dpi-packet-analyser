from __future__ import annotations

import struct
from typing import Optional

_U16_BE = struct.Struct(">H")
_EXT_HDR = struct.Struct(">HH")
_HTTP_METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")


def extract_tls_sni(payload: bytes | memoryview) -> Optional[str]:
    """
    Extracts TLS Server Name Indication (SNI) from a TLS Client Hello handshake.
    Supports SSL 3.0 through TLS 1.3 Client Hello payloads.
    """
    length = len(payload)
    if length < 44:
        return None

    # TLS Record Layer: Content Type 0x16 (Handshake), Version 0x0300..0x0304
    if payload[0] != 0x16:
        return None
    version = _U16_BE.unpack_from(payload, 1)[0]
    if version < 0x0300 or version > 0x0304:
        return None

    # Handshake Layer: Type 0x01 (Client Hello)
    if payload[5] != 0x01:
        return None

    # Skip record header (5) + handshake header (4) + client version (2) + random (32) = 43
    idx = 43
    if idx >= length:
        return None

    # Session ID
    sess_id_len = payload[idx]
    idx += 1 + sess_id_len
    if idx + 2 > length:
        return None

    # Cipher Suites
    cipher_suites_len = _U16_BE.unpack_from(payload, idx)[0]
    idx += 2 + cipher_suites_len
    if idx >= length:
        return None

    # Compression Methods
    comp_methods_len = payload[idx]
    idx += 1 + comp_methods_len
    if idx + 2 > length:
        return None

    # Extensions
    extensions_len = _U16_BE.unpack_from(payload, idx)[0]
    idx += 2
    ext_end = min(length, idx + extensions_len)

    while idx + 4 <= ext_end:
        ext_type, ext_len = _EXT_HDR.unpack_from(payload, idx)
        idx += 4
        if idx + ext_len > ext_end:
            break

        # 0x0000 = Server Name Indication
        if ext_type == 0x0000:
            if ext_len < 5:
                break
            sni_list_len = _U16_BE.unpack_from(payload, idx)[0]
            if sni_list_len < 3:
                break
            name_type = payload[idx + 2]
            name_len = _U16_BE.unpack_from(payload, idx + 3)[0]
            if name_type == 0x00 and name_len <= ext_len - 5 and idx + 5 + name_len <= ext_end:
                raw_sni = bytes(payload[idx + 5 : idx + 5 + name_len])
                return raw_sni.decode("utf-8", errors="ignore")
            break

        idx += ext_len

    return None


def extract_http_host(payload: bytes | memoryview) -> Optional[str]:
    """Extracts the Host header (without port) from a plaintext HTTP request."""
    length = len(payload)
    if length < 10:
        return None

    head = bytes(payload[:4])
    if head not in _HTTP_METHODS:
        return None

    try:
        snippet = bytes(payload[: min(length, 1024)]).decode("utf-8", errors="ignore")
    except Exception:
        return None

    for line in snippet.split("\r\n"):
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            if ":" in host:
                host = host.split(":", 1)[0].strip()
            return host or None
    return None


def extract_dns_query(payload: bytes | memoryview) -> Optional[str]:
    """Extracts the queried domain name from a DNS query packet (UDP/53)."""
    length = len(payload)
    if length < 13:
        return None

    # QR bit (bit 7 of byte 2) must be 0 for query, QDCOUNT (bytes 4-5) > 0
    if payload[2] & 0x80:
        return None
    qdcount = _U16_BE.unpack_from(payload, 4)[0]
    if qdcount == 0:
        return None

    idx = 12
    labels = []
    while idx < length:
        label_len = payload[idx]
        if label_len == 0:
            break
        if label_len > 63:
            # Compression pointer or invalid label
            break
        idx += 1
        if idx + label_len > length:
            break
        labels.append(bytes(payload[idx : idx + label_len]).decode("utf-8", errors="ignore"))
        idx += label_len

    return ".".join(labels) if labels else None


def extract_quic_sni(payload: bytes | memoryview) -> Optional[str]:
    """
    Attempts simplified SNI extraction from unencrypted QUIC Initial long-header packets
    carrying an embedded TLS Client Hello CRYPTO frame.
    """
    length = len(payload)
    if length < 55:
        return None

    # Long header bit (0x80) must be set
    if (payload[0] & 0x80) == 0:
        return None

    # Scan for embedded Client Hello handshake signature (0x01)
    for i in range(5, length - 45):
        if payload[i] == 0x01:
            sni = extract_tls_sni(payload[i - 5 :])
            if sni:
                return sni
    return None
