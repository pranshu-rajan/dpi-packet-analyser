import hmac
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import analyze, chat, packets, rules
from app.config import (
    CORS_ORIGINS,
    CORS_ORIGIN_REGEX,
    DPI_API_KEY,
    LOG_LEVEL,
    OUTPUTS_DIR,
    UPLOADS_DIR,
)
from app.database import init_db
from app.services.dpi_runner import DPIRunnerService

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("dpi.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        init_db()
    except Exception as e:
        logger.warning(f"Database initialization error: {e}")
    yield


app = FastAPI(
    title="Deep Packet Inspection (DPI) & AI Copilot Platform",
    description=(
        "Full-stack DPI system powered by an in-process multi-shard Python DPI engine "
        "with real-time streaming AI Copilot."
    ),
    version="3.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def require_api_key(request: Request, call_next):
    if DPI_API_KEY and request.method != "OPTIONS" and request.url.path.startswith("/api/"):
        provided_key = request.headers.get("x-api-key", "")
        if not hmac.compare_digest(provided_key, DPI_API_KEY):
            return JSONResponse(status_code=401, content={"detail": "Missing or invalid API key"})
    return await call_next(request)


# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_origin_regex=CORS_ORIGIN_REGEX,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

# Mount API routers
app.include_router(analyze.router)
app.include_router(packets.router)
app.include_router(rules.router)
app.include_router(chat.router)


@app.get("/")
def root():
    engine_status = DPIRunnerService.get_engine_status()
    return {
        "service": "Deep Packet Inspection (DPI) Platform",
        "version": "3.0.0",
        "status": "online",
        "engine": engine_status["engine"],
        "engine_ready": engine_status["available"],
        "docs_url": "/docs",
    }


@app.get("/health")
def health_check():
    engine_status = DPIRunnerService.get_engine_status()
    engine_ready = engine_status["available"]
    return {
        "status": "healthy" if engine_ready else "degraded",
        "engine": engine_status["engine"],
        "engine_ready": engine_ready,
        "engine_path": engine_status["engine_path"],
    }


if __name__ == "__main__":
    import uvicorn
    from app.config import HOST, PORT

    uvicorn.run("app.main:app", host=HOST, port=PORT, reload=True)
