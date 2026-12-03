from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.auth import AuthUser, get_optional_user
from app.config import SAMPLE_PCAP_PATH
from app.database import get_db
from app.models.db_models import CaptureRecord
from app.models.schemas import FilterRule, PacketDetail
from app.services.dpi_runner import ANALYSIS_CACHE
from app.services.packet_inspector import PacketInspectorService

router = APIRouter(prefix="/api/packets", tags=["Packets"])


def get_pcap_path_and_rules(
    analysis_id: Optional[str],
    db: Session,
    user: Optional[AuthUser],
) -> tuple[Path, List[FilterRule]]:
    if analysis_id and analysis_id in ANALYSIS_CACHE:
        cached = ANALYSIS_CACHE[analysis_id]
        ANALYSIS_CACHE.move_to_end(analysis_id)
        pcap_path = Path(cached["input_pcap"])
        if pcap_path.exists():
            rules = [FilterRule(**r) for r in cached.get("rules", [])]
            return pcap_path, rules

    if analysis_id:
        rec = db.query(CaptureRecord).filter(CaptureRecord.id == analysis_id).first()
        if rec:
            if rec.user_id is not None and (not user or user.id != rec.user_id):
                raise HTTPException(status_code=403, detail="Access denied for this capture session.")
            if rec.file_path:
                db_path = Path(rec.file_path)
                if db_path.exists():
                    rules = [FilterRule(**r) for r in (rec.active_rules or [])]
                    return db_path, rules

    if SAMPLE_PCAP_PATH.exists():
        return SAMPLE_PCAP_PATH, []
    raise HTTPException(status_code=404, detail="PCAP capture context not found.")


@router.get("", response_model=dict)
def get_packet_list(
    analysis_id: Optional[str] = None,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    protocol: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Returns paginated packet summary stream with filtering.
    """
    pcap_path, rules = get_pcap_path_and_rules(analysis_id, db, user)
    packets, total_count = PacketInspectorService.parse_pcap_packets(
        pcap_path=pcap_path,
        rules=rules,
        limit=limit,
        offset=offset,
        protocol_filter=protocol,
        search_query=search,
    )
    return {
        "packets": packets,
        "total": total_count,
        "limit": limit,
        "offset": offset,
    }


@router.get("/{packet_id}", response_model=PacketDetail)
def get_packet_details(
    packet_id: int,
    analysis_id: Optional[str] = None,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Returns protocol layers breakdown and raw synchronized hex dump for a packet.
    """
    pcap_path, rules = get_pcap_path_and_rules(analysis_id, db, user)
    detail = PacketInspectorService.get_packet_detail(pcap_path, packet_id, rules)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Packet #{packet_id} not found in capture.")
    return detail
