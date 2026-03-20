"""
framework/encoders/securebert.py
SecureBERT 2.0 wrapper — semantic risk scoring and attack classification.

Model : cisco-ai/SecureBERT2.0-base
Arch  : ModernBERT (replaces RoBERTa)
License: Apache 2.0 — no gate, no token required
Paper : arXiv:2510.00240
"""
from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification
import torch
from framework.encoders.base import BaseEncoder, AnalysisResult
from framework.utils.mitre  import enrich_with_mitre
from framework.utils.config import cfg
from framework.utils.logger import get_logger

log = get_logger(__name__)

# SecureBERT 2.0 base is a MLM model — for classification we use zero-shot
# or a fine-tuned head. Label map matches zero-shot candidate labels.
CANDIDATE_LABELS = [
    "remote code execution",
    "sql injection",
    "cross-site scripting",
    "server-side request forgery",
    "local file inclusion",
    "insecure direct object reference",
    "server-side template injection",
    "security misconfiguration",
    "information disclosure",
    "malicious file upload",
    "benign",
]

LABEL_MAP = {
    "Web Attack - SQL Injection": "sqli",
    "Web Attack - XSS":           "xss",
    "Web Attack - Brute Force":   "bruteforce",
    "Backdoor":                   "rce",
    "Shellcode":                  "rce",
    "Exploits":                   "rce",
    "Infiltration":               "ssrf",
    "Fuzzers":                    "lfi",
    "Reconnaissance":             "recon",
    "Port Scan":                  "recon",
    "DDoS":                       "dos",
    "DoS":                        "dos",
    "DoS GoldenEye":              "dos",
    "DoS Hulk":                   "dos",
    "DoS SlowHTTPTest":           "dos",
    "DoS Slowloris":              "dos",
    "FTP Patator":                "bruteforce",
    "SSH Patator":                "bruteforce",
    "Bot":                        "malware",
    "Worms":                      "malware",
    "Heartbleed":                 "crypto",
    "Generic":                    "unknown",
    "Analysis":                   "recon",
    "Normal":                     "benign",
}

SEVERITY_WEIGHT = {
    "sqli":             9.0,
    "xss":              8.0,
    "rce":              9.5,
    "ssrf":             8.5,
    "lfi":              8.0,
    "bruteforce":       6.0,
    "recon":            4.0,
    "dos":              3.0,
    "malware":          7.0,
    "crypto":           6.0,
    "unknown":          2.0,
    "benign":           0.0,
}


class SecureBERT(BaseEncoder):
    """
    Zero-shot attack category classifier using SecureBERT 2.0 base.
    Falls back to keyword heuristics when confidence is low.
    """

    def __init__(self, model_path: str | None = None, device: str | None = None):
        super().__init__(
            model_path=model_path or str(cfg.MODELS_DIR / "secureBERT2"),
            device=device or cfg.DEVICE,
        )
        self._pipeline = None

    def load(self) -> None:
        log.info(f"[SecureBERT2] Loading from {self.model_path}")
        self._pipeline = pipeline(
            "text-classification",
            model=self.model_path,
            tokenizer=self.model_path,
            device=0 if self.device == "cuda" else -1,
        )
        log.info("[SecureBERT2] Ready.")

    def analyze(self, text: str) -> AnalysisResult:
        self.ensure_loaded()
        text = text[: cfg.MAX_TOKEN_LEN * 4]

        try:
            # Standard text-classification pipeline output is:
            # [{'label': 'LABEL_NAME', 'score': 0.99}]
            out    = self._pipeline(text, truncation=True)[0]
            top    = out["label"]
            conf   = round(float(out["score"]), 4)
            label  = LABEL_MAP.get(top, "unknown")
        except Exception as exc:
            log.warning(f"[SecureBERT2] Inference error: {exc}")
            label, conf = "unknown", 0.0

        weight = SEVERITY_WEIGHT.get(label, 0.0)
        # Threshold — ignora classificações com baixa confiança
        # Modelo IDS tende a falso positivo em URLs web com conf < 0.85
        if conf < 0.85 and label not in ("sqli", "xss", "rce", "ssrf", "lfi"):
            label, weight = "benign", 0.0
        risk = round(conf * weight, 2)

        result = AnalysisResult(
            risk_score      = risk,
            attack_category = label,
            confidence      = conf,
            is_malicious    = label != "benign",
            source_encoder  = "SecureBERT2",
        )
        d = enrich_with_mitre({"attack_category": label})
        result.mitre_tactics      = d["mitre_tactics"]
        result.mitre_tactic_names = d["mitre_tactic_names"]
        return result
