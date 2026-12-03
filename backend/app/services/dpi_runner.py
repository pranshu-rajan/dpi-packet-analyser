import os
import uuid
from collections import OrderedDict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import (
    DPI_ENGINE_MODE,
    DPI_FPS_PER_LB,
    DPI_NUM_LBS,
    MAX_ANALYSIS_CACHE,
    OUTPUTS_DIR,
    SAMPLE_PCAP_PATH,
)
from app.engine import DPIEngine
from app.models.schemas import (
    AnalysisResponse,
    ApplicationBreakdown,
    DetectedSNI,
    FilterRule,
    SummaryStats,
    ThreadInfo,
    ThreadStats,
    ThreatIndicator,
)

# Thread-safe-enough single-process LRU store for recent analyses
ANALYSIS_CACHE: OrderedDict[str, Dict[str, Any]] = OrderedDict()


def calculate_threat_score(
    summary: SummaryStats,
    apps: List[ApplicationBreakdown],
    snis: List[DetectedSNI],
) -> tuple[int, List[ThreatIndicator]]:
    """
    Computes a 0-100 cyber threat score and generates diagnostic threat indicators
    based on DPI telemetry findings.
    """
    score = 5  # Base baseline
    indicators: List[ThreatIndicator] = []

    # Check for unencrypted HTTP traffic
    http_count = 0
    for app in apps:
        if app.name.upper() == "HTTP":
            http_count = app.count
            break

    if http_count > 0:
        score += min(35, http_count * 5)
        indicators.append(
            ThreatIndicator(
                severity="medium",
                category="plaintext",
                title="Plaintext HTTP Traffic Detected",
                description=(
                    f"Identified {http_count} unencrypted HTTP packet(s). Transmitting data over "
                    "plaintext exposes sessions to eavesdropping and credential sniffing."
                ),
                affected_count=http_count,
                suggested_action="Enforce HTTPS/TLS encryption or inspect payloads for sensitive leaks.",
            )
        )

    # Check for dropped / blocked packets
    if summary.dropped > 0:
        drop_pct = (summary.dropped / max(1, summary.total_packets)) * 100
        score += min(30, int(drop_pct * 0.8))
        indicators.append(
            ThreatIndicator(
                severity="high" if drop_pct > 10 else "medium",
                category="blocked_traffic",
                title="Active Firewall Rule Interceptions",
                description=(
                    f"DPI Engine actively blocked and dropped {summary.dropped} packet(s) "
                    f"({drop_pct:.1f}% of total traffic) according to active security policy."
                ),
                affected_count=summary.dropped,
                suggested_action="Review filtered PCAP to verify intercepted endpoints.",
            )
        )

    # Check for unknown / unclassified traffic
    unknown_count = 0
    for app in apps:
        if app.name.lower() == "unknown":
            unknown_count = app.count
            break

    if unknown_count > 0:
        unknown_pct = (unknown_count / max(1, summary.total_packets)) * 100
        if unknown_pct > 25:
            score += 15
            indicators.append(
                ThreatIndicator(
                    severity="low",
                    category="anomaly",
                    title="Elevated Unclassified Flow Volume",
                    description=(
                        f"{unknown_count} packet(s) ({unknown_pct:.1f}%) could not be classified by "
                        "SNI or standard protocol signatures. May indicate custom protocols or tunneling."
                    ),
                    affected_count=unknown_count,
                    suggested_action="Inspect raw byte payloads in Packet Explorer.",
                )
            )

    # Check for suspicious / social / video domains in enterprise context
    distracting_apps = {"TIKTOK", "TELEGRAM", "TWITTER/X", "YOUTUBE"}
    found_distracting = []
    for app in apps:
        if app.name.upper() in distracting_apps and app.count > 0:
            found_distracting.append(f"{app.name} ({app.count})")

    if found_distracting:
        indicators.append(
            ThreatIndicator(
                severity="info",
                category="policy",
                title="High-Bandwidth Application Activity",
                description=f"Detected active external platform traffic: {', '.join(found_distracting)}.",
                affected_count=len(found_distracting),
                suggested_action="Apply application blocking rules if restricted by corporate or compliance policy.",
            )
        )

    # Normalize score between 0 and 100
    score = min(100, max(0, score))
    return score, indicators


class DPIRunnerService:
    @staticmethod
    def get_engine_status() -> Dict[str, Any]:
        return {
            "engine": DPI_ENGINE_MODE,
            "version": "3.0.0",
            "engine_path": "in-process (app.engine)",
            "available": True,
            "os": os.name,
            "sample_pcap_available": SAMPLE_PCAP_PATH.exists(),
        }

    @staticmethod
    def run_engine(
        input_pcap: Path,
        rules: Optional[List[FilterRule]] = None,
        custom_id: Optional[str] = None,
    ) -> AnalysisResponse:
        if not input_pcap.exists():
            raise FileNotFoundError(f"Input PCAP file not found: {input_pcap}")

        analysis_id = custom_id or str(uuid.uuid4())[:8]
        output_pcap_name = f"filtered_{analysis_id}.pcap"
        output_pcap_path = OUTPUTS_DIR / output_pcap_name
        json_output_path = OUTPUTS_DIR / f"telemetry_{analysis_id}.json"

        active_rules = rules or []

        engine = DPIEngine(num_lbs=DPI_NUM_LBS, fps_per_lb=DPI_FPS_PER_LB)
        engine_result = engine.process(
            input_pcap=input_pcap,
            output_pcap=output_pcap_path,
            rules=active_rules,
            json_output=json_output_path,
        )

        summary = SummaryStats(
            total_packets=engine_result.stats.total_packets,
            total_bytes=engine_result.stats.total_bytes,
            tcp_packets=engine_result.stats.tcp_packets,
            udp_packets=engine_result.stats.udp_packets,
            forwarded=engine_result.stats.forwarded,
            dropped=engine_result.stats.dropped,
        )

        thread_stats = ThreadStats(
            lbs=[
                ThreadInfo(id=x["id"], dispatched=x.get("dispatched"))
                for x in engine_result.thread_stats.lbs
            ],
            fps=[
                ThreadInfo(id=x["id"], processed=x.get("processed"))
                for x in engine_result.thread_stats.fps
            ],
        )

        apps = [
            ApplicationBreakdown(
                name=str(x["name"]),
                count=int(x["count"]),
                percentage=float(x["percentage"]),
            )
            for x in engine_result.applications
        ]

        snis = [
            DetectedSNI(
                sni=str(x["sni"]),
                app=str(x["app"]),
            )
            for x in engine_result.detected_snis
        ]

        threat_score, indicators = calculate_threat_score(summary, apps, snis)

        response = AnalysisResponse(
            analysis_id=analysis_id,
            filename=input_pcap.name,
            file_size_bytes=input_pcap.stat().st_size if input_pcap.exists() else 0,
            timestamp=datetime.utcnow().isoformat() + "Z",
            duration_ms=engine_result.duration_ms,
            throughput_mbps=engine_result.throughput_mbps,
            summary=summary,
            thread_stats=thread_stats,
            applications=apps,
            detected_snis=snis,
            threat_score=threat_score,
            threat_indicators=indicators,
            active_rules=active_rules,
            output_pcap_name=output_pcap_name,
            output_pcap_download_url=f"/api/analyze/download/{output_pcap_name}",
        )

        # LRU cache update & eviction to bound memory and disk usage
        if analysis_id in ANALYSIS_CACHE:
            ANALYSIS_CACHE.move_to_end(analysis_id)
        while len(ANALYSIS_CACHE) >= MAX_ANALYSIS_CACHE:
            _, old_entry = ANALYSIS_CACHE.popitem(last=False)
            for p_str in [old_entry.get("output_pcap"), old_entry.get("json_output")]:
                if p_str and Path(p_str).exists() and not str(p_str).endswith("test_dpi.pcap"):
                    try:
                        Path(p_str).unlink(missing_ok=True)
                    except Exception:
                        pass

        # Store in cache
        ANALYSIS_CACHE[analysis_id] = {
            "response": response.model_dump(),
            "input_pcap": str(input_pcap),
            "output_pcap": str(output_pcap_path),
            "json_output": str(json_output_path),
            "rules": [r.model_dump() for r in active_rules],
        }

        return response
