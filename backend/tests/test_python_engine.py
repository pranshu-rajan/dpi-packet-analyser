import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import SAMPLE_PCAP_PATH
from app.engine import AppType, DPIEngine
from app.engine.classifier import sni_to_app_type
from app.engine.extractors import extract_dns_query, extract_http_host, extract_tls_sni
from app.engine.pcap_io import PcapReader
from app.engine.rules import RuleEngine
from app.engine.types import ip_str_to_int


def test_sni_classifier_fixes_tco_collision():
    assert sni_to_app_type("www.netflix.com") == AppType.NETFLIX
    assert sni_to_app_type("www.microsoft.com") == AppType.MICROSOFT
    assert sni_to_app_type("t.co") == AppType.TWITTER
    assert sni_to_app_type("api.t.co") == AppType.TWITTER
    assert sni_to_app_type("www.youtube.com") == AppType.YOUTUBE
    assert sni_to_app_type("yt3.ggpht.com") == AppType.YOUTUBE
    assert sni_to_app_type("www.google.com") == AppType.GOOGLE
    assert sni_to_app_type("unknown-site.example") == AppType.HTTPS


def test_extractors_on_synthetic_payloads():
    # Synthetic TLS ClientHello with SNI = example.org
    sni_bytes = b"example.org"
    sni_entry = struct.pack(">BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack(">H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack(">H", len(sni_ext)) + sni_ext
    body = (
        struct.pack(">H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack(">HH", 2, 0x1301)
        + b"\x01\x00"
        + extensions
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    tls_record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake

    assert extract_tls_sni(tls_record) == "example.org"

    http_payload = b"GET /index.html HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n"
    assert extract_http_host(http_payload) == "api.github.com"

    dns_query = (
        struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + b"\x03www\x06google\x03com\x00"
        + struct.pack(">HH", 1, 1)
    )
    assert extract_dns_query(dns_query) == "www.google.com"


def test_rule_engine_supports_wildcard_port_and_actions():
    rules = [
        {"id": "r1", "type": "domain", "value": "*.facebook.com", "action": "drop", "enabled": True},
        {"id": "r2", "type": "port", "value": "8080", "action": "drop", "enabled": True},
        {"id": "r3", "type": "ip", "value": "192.168.1.50", "action": "drop", "enabled": True},
        {"id": "r4", "type": "app", "value": "YouTube", "action": "alert", "enabled": True},
    ]
    engine = RuleEngine(rules)

    assert engine.is_blocked(0, 0, 12345, 443, AppType.FACEBOOK, "edge.facebook.com") is True
    assert engine.is_blocked(0, 0, 12345, 443, AppType.FACEBOOK, "facebook.com") is True
    assert engine.is_blocked(0, 0, 12345, 8080, AppType.HTTP, "example.com") is True
    assert engine.is_blocked(ip_str_to_int("192.168.1.50") or 0, 0, 1000, 443, AppType.HTTPS, "") is True
    # Alert action does not drop packets
    assert engine.is_blocked(0, 0, 12345, 443, AppType.YOUTUBE, "www.youtube.com") is False


def test_dpi_engine_single_and_multiprocess_parity(tmp_path: Path):
    rules = [
        {"id": "yt", "type": "app", "value": "YouTube", "enabled": True},
        {"id": "sp", "type": "domain", "value": "spotify", "enabled": True},
    ]

    out_single = tmp_path / "single.pcap"
    json_single = tmp_path / "single.json"
    res_single = DPIEngine(num_lbs=2, fps_per_lb=2, parallel_threshold=100_000).process(
        input_pcap=SAMPLE_PCAP_PATH,
        output_pcap=out_single,
        rules=rules,
        json_output=json_single,
    )

    out_multi = tmp_path / "multi.pcap"
    res_multi = DPIEngine(num_lbs=2, fps_per_lb=2, parallel_threshold=10).process(
        input_pcap=SAMPLE_PCAP_PATH,
        output_pcap=out_multi,
        rules=rules,
    )

    assert res_single.stats.total_packets == 77
    assert res_single.stats.forwarded == 75
    assert res_single.stats.dropped == 2

    assert res_multi.stats.total_packets == res_single.stats.total_packets
    assert res_multi.stats.forwarded == res_single.stats.forwarded
    assert res_multi.stats.dropped == res_single.stats.dropped
    assert res_multi.thread_stats.lbs == res_single.thread_stats.lbs
    assert res_multi.thread_stats.fps == res_single.thread_stats.fps

    # Output PCAPs must match byte-for-byte
    assert out_single.read_bytes() == out_multi.read_bytes()

    # Verify filtered PCAP contains exactly 75 packets
    with PcapReader(out_single) as reader:
        pkts = list(reader.packets())
        assert len(pkts) == 75

    # Verify Netflix & Microsoft are NOT misclassified as Twitter/X, and DNS doesn't overwrite TLS apps
    sni_map = {item["sni"]: item["app"] for item in res_single.detected_snis}
    assert sni_map["www.netflix.com"] == "Netflix"
    assert sni_map["www.microsoft.com"] == "Microsoft"
    assert sni_map["www.google.com"] == "Google"
    assert sni_map["www.facebook.com"] == "Facebook"
