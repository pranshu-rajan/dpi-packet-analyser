import asyncio
import json
import logging
import re
import struct
import uuid
from pathlib import Path
from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.auth import AuthUser, get_optional_user
from app.config import MAX_UPLOAD_SIZE_BYTES, MAX_UPLOAD_SIZE_MB, OUTPUTS_DIR, SAMPLE_PCAP_PATH, UPLOADS_DIR
from app.database import get_db
from app.engine.pcap_io import VALID_PCAP_MAGICS
from app.models.db_models import CaptureRecord, ThreatEventModel
from app.models.schemas import AnalysisResponse, CaptureHistoryItem, FilterRule
from app.services.dpi_runner import ANALYSIS_CACHE, DPIRunnerService

logger = logging.getLogger("dpi.api.analyze")
router = APIRouter(prefix="/api/analyze", tags=["Analysis"])


def _ensure_capture_access(rec: CaptureRecord, user: Optional[AuthUser]) -> None:
    """Enforces owner access for private user captures while allowing guest/public captures."""
    if rec.user_id is None:
        return
    if not user or user.id != rec.user_id:
        raise HTTPException(status_code=403, detail="Access denied for this capture session.")


def persist_analysis_to_db(
    result: AnalysisResponse,
    db: Session,
    user_id: Optional[str] = None,
    file_path: Optional[Path] = None,
) -> None:
    """
    Saves or updates network capture telemetry and threat detections into PostgreSQL/Database.
    """
    try:
        rec = db.query(CaptureRecord).filter(CaptureRecord.id == result.analysis_id).first()
        resolved_path = str(file_path) if file_path else None
        if not rec:
            rec = CaptureRecord(
                id=result.analysis_id,
                user_id=user_id,
                filename=result.filename,
                file_path=resolved_path,
                file_size_bytes=result.file_size_bytes,
                total_packets=result.summary.total_packets,
                processed_packets=result.summary.forwarded,
                dropped_packets=result.summary.dropped,
                duration_ms=result.duration_ms,
                throughput_mbps=result.throughput_mbps,
                protocol_distribution=[app.model_dump() for app in result.applications],
                top_domains=[sni.model_dump() for sni in result.detected_snis],
                summary_metrics=result.summary.model_dump(),
                thread_stats=result.thread_stats.model_dump(),
                threat_score=result.threat_score,
                threat_indicators=[ti.model_dump() for ti in result.threat_indicators],
                active_rules=[r.model_dump() for r in result.active_rules],
                status="completed",
            )
            db.add(rec)
        else:
            if user_id and not rec.user_id:
                rec.user_id = user_id
            if resolved_path:
                rec.file_path = resolved_path
            rec.total_packets = result.summary.total_packets
            rec.processed_packets = result.summary.forwarded
            rec.dropped_packets = result.summary.dropped
            rec.duration_ms = result.duration_ms
            rec.throughput_mbps = result.throughput_mbps
            rec.protocol_distribution = [app.model_dump() for app in result.applications]
            rec.top_domains = [sni.model_dump() for sni in result.detected_snis]
            rec.summary_metrics = result.summary.model_dump()
            rec.thread_stats = result.thread_stats.model_dump()
            rec.threat_score = result.threat_score
            rec.threat_indicators = [ti.model_dump() for ti in result.threat_indicators]
            rec.active_rules = [r.model_dump() for r in result.active_rules]

            db.query(ThreatEventModel).filter(ThreatEventModel.capture_id == result.analysis_id).delete()

        if result.threat_indicators:
            for ti in result.threat_indicators:
                threat = ThreatEventModel(
                    capture_id=result.analysis_id,
                    severity=ti.severity,
                    threat_type=ti.category,
                    details=f"{ti.title}: {ti.description}",
                )
                db.add(threat)

        db.commit()
    except Exception as e:
        db.rollback()
        logger.warning(f"Failed to persist capture session to DB: {e}")


@router.get("/status")
def get_status():
    return DPIRunnerService.get_engine_status()


@router.get("/history", response_model=List[CaptureHistoryItem])
def get_capture_history(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Returns paginated historical packet capture analyses scoped to the user or guest.
    """
    user_id = user.id if (user and hasattr(user, "id")) else None
    query = db.query(CaptureRecord)
    if user_id:
        query = query.filter((CaptureRecord.user_id == user_id) | (CaptureRecord.user_id.is_(None)))
    else:
        query = query.filter(CaptureRecord.user_id.is_(None))

    records = query.order_by(CaptureRecord.created_at.desc()).offset(offset).limit(limit).all()
    return [
        CaptureHistoryItem(
            id=r.id,
            filename=r.filename,
            file_size_bytes=r.file_size_bytes or 0,
            total_packets=r.total_packets or 0,
            processed_packets=r.processed_packets or 0,
            dropped_packets=r.dropped_packets or 0,
            duration_ms=r.duration_ms or 0.0,
            throughput_mbps=r.throughput_mbps or 0.0,
            status=r.status or "completed",
            created_at=r.created_at.isoformat() if r.created_at else "",
        )
        for r in records
    ]


@router.get("/session/{analysis_id}", response_model=AnalysisResponse)
def get_analysis_session(
    analysis_id: str,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Retrieves analysis details for a specific historical session.
    """
    rec = db.query(CaptureRecord).filter(CaptureRecord.id == analysis_id).first()
    if rec:
        _ensure_capture_access(rec, user)

    cached = ANALYSIS_CACHE.get(analysis_id)
    if cached and "response" in cached:
        ANALYSIS_CACHE.move_to_end(analysis_id)
        return AnalysisResponse(**cached["response"])

    if not rec:
        raise HTTPException(status_code=404, detail="Capture session not found in database.")

    summary_data = rec.summary_metrics or {
        "total_packets": rec.total_packets,
        "total_bytes": rec.file_size_bytes,
        "tcp_packets": 0,
        "udp_packets": 0,
        "forwarded": rec.processed_packets,
        "dropped": rec.dropped_packets,
    }

    output_pcap_name = f"filtered_{rec.id}.pcap"
    return AnalysisResponse(
        analysis_id=rec.id,
        filename=rec.filename,
        file_size_bytes=rec.file_size_bytes,
        timestamp=rec.created_at.strftime("%Y-%m-%d %H:%M:%S") if rec.created_at else "",
        duration_ms=rec.duration_ms or 0.0,
        throughput_mbps=rec.throughput_mbps or 0.0,
        summary=summary_data,
        thread_stats=rec.thread_stats or {"lbs": [], "fps": []},
        applications=rec.protocol_distribution or [],
        detected_snis=rec.top_domains or [],
        threat_score=rec.threat_score or 0,
        threat_indicators=rec.threat_indicators or [],
        active_rules=rec.active_rules or [],
        output_pcap_name=output_pcap_name,
        output_pcap_download_url=f"/api/analyze/download/{output_pcap_name}",
    )


@router.delete("/session/{analysis_id}")
def delete_capture_session(
    analysis_id: str,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Deletes a capture session, associated DB records, and ephemeral capture files.
    """
    rec = db.query(CaptureRecord).filter(CaptureRecord.id == analysis_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Capture session not found.")

    _ensure_capture_access(rec, user)

    uploaded_path = Path(rec.file_path) if rec.file_path else None
    db.delete(rec)
    db.commit()

    ANALYSIS_CACHE.pop(analysis_id, None)

    for artifact in [
        OUTPUTS_DIR / f"filtered_{analysis_id}.pcap",
        OUTPUTS_DIR / f"telemetry_{analysis_id}.json",
    ]:
        artifact.unlink(missing_ok=True)

    if uploaded_path and uploaded_path.exists():
        try:
            if uploaded_path.resolve().is_relative_to(UPLOADS_DIR.resolve()):
                uploaded_path.unlink(missing_ok=True)
        except Exception:
            pass

    return {"status": "success", "deleted_session_id": analysis_id}


@router.post("/sample", response_model=AnalysisResponse)
async def analyze_sample(
    rules_json: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Executes DPI Engine on the built-in test_dpi.pcap capture.
    """
    if not SAMPLE_PCAP_PATH.exists():
        raise HTTPException(status_code=404, detail="Sample PCAP file not found.")

    rules: List[FilterRule] = []
    if rules_json:
        try:
            raw_rules = json.loads(rules_json)
            rules = [FilterRule(**r) for r in raw_rules]
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid rules JSON: {str(e)}")

    try:
        result = await asyncio.to_thread(
            DPIRunnerService.run_engine,
            input_pcap=SAMPLE_PCAP_PATH,
            rules=rules,
            custom_id="sample_live",
        )
        user_id = user.id if (user and hasattr(user, "id")) else None
        persist_analysis_to_db(result, db, user_id=user_id, file_path=SAMPLE_PCAP_PATH)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/upload", response_model=AnalysisResponse)
async def upload_and_analyze(
    file: UploadFile = File(...),
    rules_json: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Uploads a custom .pcap / .cap file and executes DPI inspection with size and magic validation.
    """
    if not file.filename or not file.filename.lower().endswith((".pcap", ".cap")):
        raise HTTPException(status_code=400, detail="Only standard .pcap and .cap files are supported.")

    raw_name = Path(file.filename).name
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", raw_name)
    file_id = str(uuid.uuid4())[:8]
    dest_path = UPLOADS_DIR / f"{file_id}_{safe_name}"

    header_bytes = await file.read(24)
    if len(header_bytes) < 24:
        raise HTTPException(status_code=400, detail="Invalid PCAP file: file is truncated (under 24 bytes).")

    magic = struct.unpack("<I", header_bytes[:4])[0]
    if magic not in VALID_PCAP_MAGICS:
        raise HTTPException(status_code=400, detail="Invalid PCAP file: unrecognized magic header.")

    total_bytes = len(header_bytes)
    with open(dest_path, "wb") as buffer:
        buffer.write(header_bytes)
        while chunk := await file.read(1024 * 1024):
            total_bytes += len(chunk)
            if total_bytes > MAX_UPLOAD_SIZE_BYTES:
                buffer.close()
                dest_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=413,
                    detail=f"File too large (exceeds {MAX_UPLOAD_SIZE_MB}MB limit).",
                )
            buffer.write(chunk)

    rules: List[FilterRule] = []
    if rules_json:
        try:
            raw_rules = json.loads(rules_json)
            rules = [FilterRule(**r) for r in raw_rules]
        except Exception as e:
            dest_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail=f"Invalid rules JSON: {str(e)}")

    try:
        result = await asyncio.to_thread(
            DPIRunnerService.run_engine,
            input_pcap=dest_path,
            rules=rules,
            custom_id=file_id,
        )
        user_id = user.id if (user and hasattr(user, "id")) else None
        persist_analysis_to_db(result, db, user_id=user_id, file_path=dest_path)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/refilter", response_model=AnalysisResponse)
async def refilter_capture(
    analysis_id: str = Form(...),
    rules_json: str = Form(...),
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Re-filters an already loaded capture using updated firewall rules.
    Supports both in-memory cache and DB-backed path lookup across restarts.
    """
    rec = db.query(CaptureRecord).filter(CaptureRecord.id == analysis_id).first()
    if rec:
        _ensure_capture_access(rec, user)

    cached = ANALYSIS_CACHE.get(analysis_id)
    input_path: Optional[Path] = None

    if cached:
        candidate = Path(cached["input_pcap"])
        if candidate.exists():
            input_path = candidate
    if input_path is None and rec and rec.file_path:
        candidate = Path(rec.file_path)
        if candidate.exists():
            input_path = candidate
    if input_path is None and analysis_id == "sample_live" and SAMPLE_PCAP_PATH.exists():
        input_path = SAMPLE_PCAP_PATH

    if input_path is None:
        raise HTTPException(status_code=404, detail="Analysis session not found. Please re-upload PCAP.")

    try:
        raw_rules = json.loads(rules_json)
        rules = [FilterRule(**r) for r in raw_rules]
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid rules JSON: {str(e)}")

    try:
        result = await asyncio.to_thread(
            DPIRunnerService.run_engine,
            input_pcap=input_path,
            rules=rules,
            custom_id=analysis_id,
        )
        user_id = user.id if (user and hasattr(user, "id")) else None
        persist_analysis_to_db(result, db, user_id=user_id, file_path=input_path)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/download/{filename}")
def download_filtered_pcap(filename: str):
    """
    Downloads the filtered PCAP generated by the DPI engine with path traversal defense.
    """
    safe_name = Path(filename).name
    file_path = (OUTPUTS_DIR / safe_name).resolve()

    if not file_path.is_relative_to(OUTPUTS_DIR.resolve()) or not file_path.exists():
        raise HTTPException(status_code=404, detail="File not found or access denied.")

    return FileResponse(
        path=str(file_path),
        filename=safe_name,
        media_type="application/vnd.tcpdump.pcap",
    )


@router.get("/latest", response_model=AnalysisResponse)
async def get_latest_analysis(
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Returns the most recent analysis from cache or executes sample if empty.
    """
    if ANALYSIS_CACHE:
        latest_key = next(reversed(ANALYSIS_CACHE))
        return AnalysisResponse(**ANALYSIS_CACHE[latest_key]["response"])
    return await analyze_sample(db=db, user=user)
