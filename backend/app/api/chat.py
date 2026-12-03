import json
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.auth import AuthUser, get_optional_user
from app.database import SessionLocal, get_db
from app.models.db_models import CaptureRecord, ChatMessageModel
from app.models.schemas import ChatMessage, ChatRequest
from app.services.ai_agent import AIAgentService

logger = logging.getLogger("dpi.api.chat")
router = APIRouter(prefix="/api/chat", tags=["AI Copilot"])


@router.get("/history/{analysis_id}", response_model=List[ChatMessage])
def get_chat_history(
    analysis_id: str,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Retrieves stored chat messages for a specific network analysis session.
    """
    rec = db.query(CaptureRecord).filter(CaptureRecord.id == analysis_id).first()
    if rec and rec.user_id is not None and (not user or user.id != rec.user_id):
        raise HTTPException(status_code=403, detail="Access denied for this capture session.")

    messages = (
        db.query(ChatMessageModel)
        .filter(ChatMessageModel.capture_id == analysis_id)
        .order_by(ChatMessageModel.created_at.asc())
        .all()
    )

    return [ChatMessage(role=m.role, content=m.content) for m in messages]


@router.post("/stream")
async def chat_stream(
    request: ChatRequest,
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Server-Sent Events (SSE) streaming endpoint for AI Network Copilot with database persistence.
    """
    collected_tokens = []
    user_id = user.id if (user and hasattr(user, "id")) else None

    async def event_generator():
        try:
            async for token in AIAgentService.stream_chat(request.messages, request.analysis_id):
                collected_tokens.append(token)
                payload = json.dumps({"token": token})
                yield f"data: {payload}\n\n"

            if request.analysis_id and request.messages:
                last_user_msg = request.messages[-1]
                full_reply = "".join(collected_tokens)
                db = SessionLocal()
                try:
                    db.add(
                        ChatMessageModel(
                            capture_id=request.analysis_id,
                            user_id=user_id,
                            role="user",
                            content=last_user_msg.content,
                        )
                    )
                    if full_reply:
                        db.add(
                            ChatMessageModel(
                                capture_id=request.analysis_id,
                                user_id=user_id,
                                role="assistant",
                                content=full_reply,
                            )
                        )
                    db.commit()
                except Exception as e:
                    db.rollback()
                    logger.warning(f"Failed to persist chat message: {e}")
                finally:
                    db.close()

        except Exception as e:
            err_payload = json.dumps({"error": str(e)})
            yield f"data: {err_payload}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
