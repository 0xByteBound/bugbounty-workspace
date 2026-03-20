"""
framework/encoders/securebert_ner.py
SecureBERT 2.0 NER wrapper — cybersecurity named entity recognition.

Model  : cisco-ai/SecureBERT2.0-NER
Arch   : ModernBERTForTokenClassification
F1     : 0.945  (+21% vs original SecureBERT-NER)
License: Apache 2.0
Entities: Indicator, Malware, Organization, System, Vulnerability
"""
import re
from transformers import pipeline, AutoTokenizer
from framework.encoders.base import BaseEncoder, AnalysisResult
from framework.utils.config  import cfg
from framework.utils.logger  import get_logger

log = get_logger(__name__)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
IP_PATTERN  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# SecureBERT2.0-NER entity groups
ENTITY_TYPE_MAP = {
    "Indicator":     "indicator",
    "Malware":       "malware",
    "Organization":  "organization",
    "System":        "system",
    "Vulnerability": "vulnerability",
    # kept for backward compat with old NER model
    "IP":   "ip",
    "CVE":  "cve",
    "MAL":  "malware",
    "TOOL": "tool",
    "TTP":  "ttp",
}


class SecureBERTNER(BaseEncoder):
    """
    Extracts structured cyber entities from security text using
    SecureBERT 2.0 NER (Apache 2.0, no gate).
    """

    def __init__(self, model_path: str | None = None, device: str | None = None):
        super().__init__(
            model_path=model_path or str(cfg.MODELS_DIR / "secureBERT2-NER"),
            device=device or cfg.DEVICE,
        )
        self._pipeline = None

    def load(self) -> None:
        log.info(f"[SecureBERT2-NER] Loading from {self.model_path}")
        # NER model uses TF weights — load via pipeline which handles both
        self._pipeline = pipeline(
            "token-classification",
            model=self.model_path,
            tokenizer=self.model_path,
            aggregation_strategy="simple",
            device=0 if self.device == "cuda" else -1,
        )
        log.info("[SecureBERT2-NER] Ready.")

    def analyze(self, text: str) -> AnalysisResult:
        self.ensure_loaded()
        text_trunc = text[: cfg.MAX_TOKEN_LEN * 4]

        try:
            raw_entities = self._pipeline(text_trunc)
        except Exception as exc:
            log.warning(f"[SecureBERT2-NER] Inference error: {exc}")
            raw_entities = []

        entities = []
        cves     = []

        for ent in raw_entities:
            group = ENTITY_TYPE_MAP.get(
                ent.get("entity_group", ""),
                ent.get("entity_group", "other")
            )
            value = ent.get("word", "").strip()
            score = round(float(ent.get("score", 0)), 4)

            if not value:
                continue

            entities.append({"type": group, "value": value, "confidence": score})

            # Collect CVEs from "Vulnerability" entities and regex
            if group in ("vulnerability", "cve") or CVE_PATTERN.match(value):
                cve_norm = value.upper().strip()
                if cve_norm not in cves and cve_norm.startswith("CVE-"):
                    cves.append(cve_norm)

        # Fallback regex CVE extraction
        for match in CVE_PATTERN.finditer(text_trunc):
            cve_id = match.group(0).upper()
            if cve_id not in cves:
                cves.append(cve_id)

        return AnalysisResult(
            entities       = entities,
            cves           = cves,
            risk_score     = min(len(cves) * 1.5 + len(entities) * 0.3, 10.0),
            source_encoder = "SecureBERT2-NER",
            confidence     = 1.0 if entities else 0.0,
        )
