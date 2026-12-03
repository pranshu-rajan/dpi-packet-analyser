from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.engine.flow_tracker import FastPathShard
from app.engine.parser import parse_packet
from app.engine.pcap_io import PcapReader, PcapWriter
from app.engine.rules import RuleEngine
from app.engine.types import (
    DPIStats,
    EngineResult,
    ParsedPacket,
    RawPacket,
    ThreadStats,
    five_tuple_hash,
)

# Above this packet count, FastPath shards execute across CPU cores via ProcessPoolExecutor
PARALLEL_PACKET_THRESHOLD = 10_000


def _process_fp_shard_worker(
    args: Tuple[int, List[Tuple[int, ParsedPacket, bytes]], List[Dict[str, Any]]]
) -> Tuple[int, List[Tuple[int, bool]], int, int, int, Dict[str, int], Dict[str, str], Dict[str, int]]:
    """
    Picklable worker function for multiprocessing FastPath shard execution.
    """
    shard_id, shard_items, serialized_rules = args
    rule_engine = RuleEngine(serialized_rules)
    shard = FastPathShard(shard_id=shard_id, rule_engine=rule_engine)
    decisions: List[Tuple[int, bool]] = []

    for orig_idx, pkt, raw_bytes in shard_items:
        dropped, _, _ = shard.process_packet(pkt, raw_bytes)
        decisions.append((orig_idx, dropped))

    return (
        shard_id,
        decisions,
        shard.processed,
        shard.forwarded,
        shard.dropped,
        shard.app_counts,
        shard.detected_snis,
        rule_engine.hit_counts,
    )


def _serialize_rules(rules: Optional[Iterable[object]]) -> List[Dict[str, Any]]:
    if not rules:
        return []
    serialized: List[Dict[str, Any]] = []
    for r in rules:
        if isinstance(r, dict):
            serialized.append(dict(r))
        else:
            serialized.append(
                {
                    "id": getattr(r, "id", ""),
                    "type": getattr(r, "type", ""),
                    "value": getattr(r, "value", ""),
                    "enabled": getattr(r, "enabled", True),
                    "action": getattr(r, "action", "drop"),
                }
            )
    return serialized


class DPIEngine:
    """
    Pure-Python Multi-Shard Deep Packet Inspection Engine.

    Architecture:
      Reader -> Load Balancer Shards (5-tuple hash) -> Fast Path Shards -> Output PCAP Writer

    Uses zero-copy-oriented in-process sharding for responsive small/medium captures,
    and automatically switches to multi-process Fast Path workers above PARALLEL_PACKET_THRESHOLD
    to bypass Python's GIL on large captures.
    """

    def __init__(
        self,
        num_lbs: int = 2,
        fps_per_lb: int = 2,
        parallel_threshold: int = PARALLEL_PACKET_THRESHOLD,
    ) -> None:
        self.num_lbs = max(1, num_lbs)
        self.fps_per_lb = max(1, fps_per_lb)
        self.total_fps = self.num_lbs * self.fps_per_lb
        self.parallel_threshold = parallel_threshold

    def process(
        self,
        input_pcap: Path,
        output_pcap: Optional[Path] = None,
        rules: Optional[Iterable[object]] = None,
        json_output: Optional[Path] = None,
    ) -> EngineResult:
        t0 = time.perf_counter()
        input_path = Path(input_pcap)

        stats = DPIStats()
        lb_dispatched = [0] * self.num_lbs
        fp_processed = [0] * self.total_fps

        serialized_rules = _serialize_rules(rules)
        rule_engine = RuleEngine(serialized_rules)

        # Phase 1: Read and parse IP/TCP/UDP packets (matching C++ dpi_mt.cpp behavior)
        parsed_packets: List[Tuple[RawPacket, ParsedPacket]] = []
        with PcapReader(input_path) as reader:
            global_header = reader.global_header
            assert global_header is not None

            for raw in reader.packets():
                pkt = parse_packet(raw)
                if pkt is None or not pkt.has_ip or (not pkt.has_tcp and not pkt.has_udp) or pkt.tuple is None:
                    continue
                stats.total_packets += 1
                stats.total_bytes += raw.data.__len__()
                if pkt.has_tcp:
                    stats.tcp_packets += 1
                elif pkt.has_udp:
                    stats.udp_packets += 1
                parsed_packets.append((raw, pkt))

        # Phase 2: Route via Load Balancers -> Fast Path shards
        total_ip_pkts = len(parsed_packets)
        dropped_flags = [False] * total_ip_pkts

        if total_ip_pkts > self.parallel_threshold and self.total_fps > 1:
            # Partition into flow-consistent FP shard buckets
            fp_buckets: List[List[Tuple[int, ParsedPacket, bytes]]] = [[] for _ in range(self.total_fps)]
            for idx, (raw, pkt) in enumerate(parsed_packets):
                assert pkt.tuple is not None
                h = five_tuple_hash(pkt.tuple)
                lb_idx = h % self.num_lbs
                lb_dispatched[lb_idx] += 1
                fp_local = h % self.fps_per_lb
                fp_idx = lb_idx * self.fps_per_lb + fp_local
                fp_buckets[fp_idx].append((idx, pkt, raw.data))

            worker_tasks = [
                (fp_idx, fp_buckets[fp_idx], serialized_rules)
                for fp_idx in range(self.total_fps)
                if fp_buckets[fp_idx]
            ]

            max_workers = min(len(worker_tasks), os.cpu_count() or 2)
            with ProcessPoolExecutor(max_workers=max_workers) as pool:
                for (
                    shard_id,
                    decisions,
                    processed,
                    forwarded,
                    dropped,
                    app_counts,
                    snis,
                    hits,
                ) in pool.map(_process_fp_shard_worker, worker_tasks):
                    fp_processed[shard_id] = processed
                    stats.forwarded += forwarded
                    stats.dropped += dropped
                    for orig_idx, is_dropped in decisions:
                        dropped_flags[orig_idx] = is_dropped
                    for app_name, cnt in app_counts.items():
                        stats.app_counts[app_name] = stats.app_counts.get(app_name, 0) + cnt
                    for sni_host, sni_app in snis.items():
                        existing_app = stats.detected_snis.get(sni_host)
                        if existing_app is None or (existing_app == "DNS" and sni_app != "DNS"):
                            stats.detected_snis[sni_host] = sni_app
                    for r_id, h_cnt in hits.items():
                        stats.rule_hits[r_id] = stats.rule_hits.get(r_id, 0) + h_cnt
        else:
            # Fast single-process sharded execution (avoids process-spawn latency)
            fp_shards = [FastPathShard(i, rule_engine) for i in range(self.total_fps)]
            for idx, (raw, pkt) in enumerate(parsed_packets):
                assert pkt.tuple is not None
                h = five_tuple_hash(pkt.tuple)
                lb_idx = h % self.num_lbs
                lb_dispatched[lb_idx] += 1
                fp_local = h % self.fps_per_lb
                fp_idx = lb_idx * self.fps_per_lb + fp_local

                is_dropped, _, _ = fp_shards[fp_idx].process_packet(pkt, raw.data)
                dropped_flags[idx] = is_dropped

            for i, shard in enumerate(fp_shards):
                fp_processed[i] = shard.processed
                stats.forwarded += shard.forwarded
                stats.dropped += shard.dropped
                for app_name, cnt in shard.app_counts.items():
                    stats.app_counts[app_name] = stats.app_counts.get(app_name, 0) + cnt
                for sni_host, sni_app in shard.detected_snis.items():
                    existing_app = stats.detected_snis.get(sni_host)
                    if existing_app is None or (existing_app == "DNS" and sni_app != "DNS"):
                        stats.detected_snis[sni_host] = sni_app
            stats.rule_hits = dict(rule_engine.hit_counts)

        # Phase 3: Write filtered PCAP preserving packet order
        if output_pcap is not None:
            with PcapWriter(Path(output_pcap), global_header) as writer:
                for idx, (raw, _) in enumerate(parsed_packets):
                    if not dropped_flags[idx]:
                        writer.write_packet(raw.ts_sec, raw.ts_usec, raw.data, raw.orig_len)

        elapsed_sec = max(1e-9, time.perf_counter() - t0)
        duration_ms = round(elapsed_sec * 1000.0, 3)
        throughput_mbps = round((stats.total_bytes * 8.0) / (elapsed_sec * 1_000_000.0), 3)

        total_pkts = stats.total_packets
        sorted_apps = sorted(stats.app_counts.items(), key=lambda kv: kv[1], reverse=True)
        applications = [
            {
                "name": app_name,
                "count": count,
                "percentage": round((100.0 * count / total_pkts) if total_pkts > 0 else 0.0, 2),
            }
            for app_name, count in sorted_apps
        ]
        detected_snis = [{"sni": sni, "app": app_name} for sni, app_name in stats.detected_snis.items()]

        thread_stats = ThreadStats(
            lbs=[{"id": i, "dispatched": lb_dispatched[i]} for i in range(self.num_lbs)],
            fps=[{"id": i, "processed": fp_processed[i]} for i in range(self.total_fps)],
        )

        result = EngineResult(
            stats=stats,
            thread_stats=thread_stats,
            duration_ms=duration_ms,
            throughput_mbps=throughput_mbps,
            applications=applications,
            detected_snis=detected_snis,
        )

        if json_output is not None:
            self._write_json_report(Path(json_output), result)

        return result

    @staticmethod
    def _write_json_report(filepath: Path, result: EngineResult) -> None:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": {
                "total_packets": result.stats.total_packets,
                "total_bytes": result.stats.total_bytes,
                "tcp_packets": result.stats.tcp_packets,
                "udp_packets": result.stats.udp_packets,
                "forwarded": result.stats.forwarded,
                "dropped": result.stats.dropped,
            },
            "thread_stats": {
                "lbs": result.thread_stats.lbs,
                "fps": result.thread_stats.fps,
            },
            "applications": result.applications,
            "detected_snis": result.detected_snis,
            "duration_ms": result.duration_ms,
            "throughput_mbps": result.throughput_mbps,
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.engine",
        description="Python DPI Engine v3.0 - Multi-Shard Deep Packet Inspection",
    )
    parser.add_argument("input_pcap", help="Path to input .pcap file")
    parser.add_argument("output_pcap", help="Path to filtered output .pcap file")
    parser.add_argument("--block-ip", action="append", default=[], help="Block IP address")
    parser.add_argument("--block-app", action="append", default=[], help="Block application name")
    parser.add_argument("--block-domain", action="append", default=[], help="Block domain pattern")
    parser.add_argument("--block-port", action="append", default=[], help="Block TCP/UDP port")
    parser.add_argument("--json-output", "--json", dest="json_output", default=None, help="Write telemetry JSON report")
    parser.add_argument("--lbs", type=int, default=2, help="Number of load balancer shards")
    parser.add_argument("--fps", type=int, default=2, help="Fast path shards per load balancer")

    args = parser.parse_args(argv)

    rules: List[Dict[str, Any]] = []
    for ip in args.block_ip:
        rules.append({"id": f"cli-ip-{ip}", "type": "ip", "value": ip, "enabled": True})
    for app in args.block_app:
        rules.append({"id": f"cli-app-{app}", "type": "app", "value": app, "enabled": True})
    for dom in args.block_domain:
        rules.append({"id": f"cli-dom-{dom}", "type": "domain", "value": dom, "enabled": True})
    for port in args.block_port:
        rules.append({"id": f"cli-port-{port}", "type": "port", "value": port, "enabled": True})

    engine = DPIEngine(num_lbs=args.lbs, fps_per_lb=args.fps)
    result = engine.process(
        input_pcap=Path(args.input_pcap),
        output_pcap=Path(args.output_pcap),
        rules=rules,
        json_output=Path(args.json_output) if args.json_output else None,
    )

    print(
        f"[Python DPI Engine] Processed {result.stats.total_packets} packets "
        f"({result.stats.forwarded} forwarded, {result.stats.dropped} dropped) "
        f"in {result.duration_ms:.2f} ms ({result.throughput_mbps:.2f} Mbps)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
