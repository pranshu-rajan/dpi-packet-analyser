import os
import re
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_DIR = BASE_DIR.parent

# Load environment variables from root .env or backend/.env
load_dotenv(WORKSPACE_DIR / ".env")
load_dotenv(BASE_DIR / ".env")
load_dotenv()

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").strip().lower()
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip().upper()

PACKET_ANALYZER_DIR = WORKSPACE_DIR / "Packet_analyzer"
_BACKEND_SAMPLE_PCAP = BASE_DIR / "data" / "test_dpi.pcap"
SAMPLE_PCAP_PATH = _BACKEND_SAMPLE_PCAP if _BACKEND_SAMPLE_PCAP.exists() else (PACKET_ANALYZER_DIR / "test_dpi.pcap")

UPLOADS_DIR = BASE_DIR / "uploads"
OUTPUTS_DIR = BASE_DIR / "outputs"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)

DPI_ENGINE_MODE = os.getenv("DPI_ENGINE_MODE", "python-multi-shard")
DPI_NUM_LBS = max(1, int(os.getenv("DPI_NUM_LBS", 2)))
DPI_FPS_PER_LB = max(1, int(os.getenv("DPI_FPS_PER_LB", 2)))

MAX_UPLOAD_SIZE_MB = max(1, int(os.getenv("MAX_UPLOAD_SIZE_MB", 50)))
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024
MAX_ANALYSIS_CACHE = max(5, int(os.getenv("MAX_ANALYSIS_CACHE", 50)))

PORT = int(os.getenv("PORT", 8000))
HOST = os.getenv("HOST", "0.0.0.0")

raw_cors = os.getenv("CORS_ORIGINS", "*")
if raw_cors == "*":
    CORS_ORIGINS = ["http://localhost:3000", "http://127.0.0.1:3000"]
    CORS_ORIGIN_REGEX = None
else:
    configured_origins = [orig.strip() for orig in raw_cors.split(",") if orig.strip()]
    CORS_ORIGINS = [origin for origin in configured_origins if "*" not in origin]
    wildcard_origins = [re.escape(origin).replace(r"\*", ".*") for origin in configured_origins if "*" in origin]
    CORS_ORIGIN_REGEX = f"^({'|'.join(wildcard_origins)})$" if wildcard_origins else None

DPI_API_KEY = os.getenv("DPI_API_KEY", "").strip()
SUPABASE_JWT_SECRET = os.getenv("SUPABASE_JWT_SECRET", "").strip()
ALLOW_UNVERIFIED_JWT = (
    os.getenv("ALLOW_UNVERIFIED_JWT", "true" if ENVIRONMENT != "production" else "false")
    .strip()
    .lower()
    == "true"
)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

# Database Configuration (PostgreSQL / Supabase with SQLite fallback)
raw_db_url = os.getenv("DATABASE_URL", "").strip()
if not raw_db_url:
    DATABASE_URL = f"sqlite:///{BASE_DIR / 'dpi.db'}"
elif raw_db_url.startswith("postgres://"):
    DATABASE_URL = raw_db_url.replace("postgres://", "postgresql://", 1)
else:
    DATABASE_URL = raw_db_url
