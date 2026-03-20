"""
framework/utils/config.py
Loads .env and exposes a typed Config object used across the framework.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_ROOT / ".env", override=False)


class Config:
    # Paths
    PROJECT_ROOT = Path(os.getenv("PROJECT_ROOT", _ROOT))
    RECON_DIR    = Path(os.getenv("RECON_DIR",    _ROOT / "recon"))
    MODELS_DIR   = Path(os.getenv("MODELS_DIR",   _ROOT / "models"))
    REPORTS_DIR  = Path(os.getenv("REPORTS_DIR",  _ROOT / "reports"))

    # ── Cisco AI / SecureBERT 2.0 model IDs ──────────────────────────────────
    # All public, Apache 2.0, no gate — drop-in replacements
    MODEL_SECUREBERT      = os.getenv("MODEL_SECUREBERT",      "models/secureBERT2")
    MODEL_SECUREBERT_NER  = os.getenv("MODEL_SECUREBERT_NER",  "models/secureBERT2-NER")
    MODEL_CODEBERT        = os.getenv("MODEL_CODEBERT",        "models/secureBERT2")
    MODEL_GRAPHCODEBERT   = os.getenv("MODEL_GRAPHCODEBERT",   "models/secureBERT2-vuln")

    # HuggingFace token (optional for public models)
    HF_TOKEN = os.getenv("HF_TOKEN", "")

    # Inference
    DEVICE        = os.getenv("DEVICE", "cpu")
    LOAD_IN_8BIT  = os.getenv("LOAD_IN_8BIT", "false").lower() == "true"
    BATCH_SIZE    = int(os.getenv("BATCH_SIZE", "16"))
    MAX_TOKEN_LEN = int(os.getenv("MAX_TOKEN_LENGTH", "512"))

    # Risk
    MIN_RISK_SCORE                = float(os.getenv("MIN_RISK_SCORE", "5.0"))
    CRITICAL_ESCALATION_THRESHOLD = float(os.getenv("CRITICAL_ESCALATION_THRESHOLD", "7.5"))

    # NVD
    NVD_API_KEY = os.getenv("NVD_API_KEY", "")

    # Planner (optional)
    PLANNER_ENABLED  = os.getenv("PLANNER_ENABLED", "false").lower() == "true"
    PLANNER_ENDPOINT = os.getenv("PLANNER_ENDPOINT", "http://localhost:11434/api/chat")
    PLANNER_MODEL    = os.getenv("PLANNER_MODEL", "qwen3:4b")

    # Report
    REPORT_FORMAT = os.getenv("REPORT_FORMAT", "html")
    INCLUDE_RAW   = os.getenv("INCLUDE_RAW_ENCODER_OUTPUT", "false").lower() == "true"

    # Logging
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    LOG_FILE  = Path(os.getenv("LOG_FILE", _ROOT / "logs" / "framework.log"))


cfg = Config()
