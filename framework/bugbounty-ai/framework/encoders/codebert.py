"""
framework/encoders/codebert.py
Payload & URL maliciousness classification.

Model  : cisco-ai/SecureBERT2.0-base  (same base, zero-shot)
Trained: 53M code tokens + 13B text tokens
License: Apache 2.0

Note: SecureBERT 2.0 base was trained on BOTH text and code corpora,
so it replaces microsoft/codebert-base while adding cybersecurity domain
knowledge. We use zero-shot-classification for payload categorisation
and fast regex heuristics as a pre-filter.
"""
import re
from transformers import pipeline
from framework.encoders.base import BaseEncoder, AnalysisResult
from framework.utils.mitre   import enrich_with_mitre
from framework.utils.config  import cfg
from framework.utils.logger  import get_logger

log = get_logger(__name__)

# ── Fast heuristic pre-filter ─────────────────────────────────────────────────
MALICIOUS_PATTERNS = [
    (re.compile(r"union[\s+]select",         re.I), "sqli",  9.0),
    (re.compile(r"<script[^>]*>",            re.I), "xss",   8.0),
    (re.compile(r"eval\s*\(",                re.I), "rce",   8.5),
    (re.compile(r"\.\./",                         ), "lfi",   7.5),
    (re.compile(r"cmd=|exec\s*\(",           re.I), "rce",   9.0),
    (re.compile(r"javascript:",              re.I), "xss",   7.0),
    (re.compile(r"onerror\s*=",              re.I), "xss",   8.0),
    (re.compile(r"base64_decode",            re.I), "rce",   7.5),
    (re.compile(r"sleep\(\d+\)",             re.I), "sqli",  8.0),
    (re.compile(r"127\.0\.0\.1|localhost",        ), "ssrf",  6.0),
    (re.compile(r"file:///",                      ), "lfi",   8.5),
    (re.compile(r"\{\{.*?\}\}",                   ), "ssti",  8.0),
    (re.compile(r"\$\{jndi:",                re.I), "rce",   10.0),
    (re.compile(r"'--\s*$|';\s*drop",        re.I), "sqli",  9.0),
]

PAYLOAD_LABELS = [
    "sql injection payload",
    "cross-site scripting payload",
    "remote code execution payload",
    "server-side request forgery payload",
    "path traversal payload",
    "benign input",
]

LABEL_TO_CATEGORY = {
    "sql injection payload":               "sqli",
    "cross-site scripting payload":        "xss",
    "remote code execution payload":       "rce",
    "server-side request forgery payload": "ssrf",
    "path traversal payload":              "lfi",
    "benign input":                        "benign",
}


class CodeBERT(BaseEncoder):
    """
    Payload/URL classifier backed by SecureBERT 2.0.
    Uses regex fast-path first, model for ambiguous inputs.
    """

    def __init__(self, model_path: str | None = None, device: str | None = None):
        super().__init__(
            model_path=model_path or str(cfg.MODELS_DIR / "secureBERT2"),
            device=device or cfg.DEVICE,
        )
        self._pipeline = None

    def load(self) -> None:
        log.info(f"[CodeBERT→SB2] Loading from {self.model_path}")
        self._pipeline = pipeline(
            "text-classification",
            model=self.model_path,
            tokenizer=self.model_path,
            device=0 if self.device == "cuda" else -1,
        )
        log.info("[CodeBERT→SB2] Ready.")

    def _heuristic(self, text: str):
        best = None
        for pattern, category, score in MALICIOUS_PATTERNS:
            if pattern.search(text):
                if best is None or score > best[1]:
                    best = (category, score)
        return best

    def analyze(self, text: str) -> AnalysisResult:
        self.ensure_loaded()
        text = text.strip()

        # Fast path
        hit = self._heuristic(text)
        if hit:
            category, score = hit
            result = AnalysisResult(
                risk_score      = score,
                attack_category = category,
                is_malicious    = True,
                confidence      = 0.95,
                source_encoder  = "CodeBERT→SB2",
            )
            d = enrich_with_mitre({"attack_category": category})
            result.mitre_tactics      = d["mitre_tactics"]
            result.mitre_tactic_names = d["mitre_tactic_names"]
            return result

        # Model path
        try:
            # Import LABEL_MAP from securebert for consistency
            from framework.encoders.securebert import LABEL_MAP
            out      = self._pipeline(text[:512], truncation=True)[0]
            top      = out["label"]
            conf     = round(float(out["score"]), 4)
            category = LABEL_MAP.get(top, "unknown")
            is_mal   = category != "benign"
            risk     = round(conf * (8.0 if is_mal else 1.5), 2)
        except Exception as exc:
            log.warning(f"[CodeBERT→SB2] Inference error: {exc}")
            category, conf, is_mal, risk = "unknown", 0.0, False, 0.0

        result = AnalysisResult(
            risk_score      = risk,
            attack_category = category,
            is_malicious    = is_mal,
            confidence      = conf,
            source_encoder  = "CodeBERT→SB2",
        )
        d = enrich_with_mitre({"attack_category": category})
        result.mitre_tactics      = d["mitre_tactics"]
        result.mitre_tactic_names = d["mitre_tactic_names"]
        return result
