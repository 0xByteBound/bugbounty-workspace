"""
framework/encoders/graphcodebert.py
Code vulnerability / sink detection.

Model  : cisco-ai/SecureBERT2.0-code-vuln-detection
Arch   : ModernBERT fine-tuned for vulnerability detection in source code
License: Apache 2.0
Tasks  : XSS/SQLi/RCE sink detection, user-input tracing, vuln classification

Replaces: microsoft/graphcodebert-base
Upgrade : domain-specific fine-tune on vuln detection vs generic code model
"""
import re
from typing import Dict, List, Tuple
from transformers import pipeline, AutoTokenizer
from framework.encoders.base import BaseEncoder, AnalysisResult
from framework.utils.config  import cfg
from framework.utils.logger  import get_logger

log = get_logger(__name__)

# ── Sink pattern library ──────────────────────────────────────────────────────
SINK_PATTERNS: List[Tuple[re.Pattern, str, float]] = [
    # XSS
    (re.compile(r"document\.write\s*\(",        re.I), "xss",  8.5),
    # innerHTML só é XSS se receber input não sanitizado
    (re.compile(r"innerHTML\s*=\s*[^\"'\s]", re.I), "xss", 8.0),
    (re.compile(r"outerHTML\s*=",               re.I), "xss",  8.0),
    (re.compile(r"insertAdjacentHTML\s*\(",      re.I), "xss",  8.0),
    (re.compile(r"\.html\s*\(",                  re.I), "xss",  7.5),
    (re.compile(r"eval\s*\(",                    re.I), "xss",  9.0),
    (re.compile(r"setTimeout\s*\(\s*[\"']",      re.I), "xss",  7.0),
    # location.href só é vuln se recebe input do usuário diretamente
    (re.compile(r"location\.href\s*=\s*(window\.)?(location\.)?(search|hash|query|param|input|req|user)",  re.I), "open_redirect", 6.5),
    # SQLi
    (re.compile(r'["\'][\s]*\+[\s]*(req|request|params|query|body|input)', re.I), "sqli", 8.5),
    (re.compile(r"db\.query\s*\(",               re.I), "sqli", 8.0),
    (re.compile(r"execute\s*\(\s*[\"'].*%s",     re.I), "sqli", 8.5),
    (re.compile(r"cursor\.execute\s*\(",          re.I), "sqli", 8.0),
    # RCE
    # RCE — exec() sozinho é falso positivo em JS (RegExp.exec)
    (re.compile(r"child_process.*exec\s*\(|exec\s*\(\s*['\"]", re.I), "rce", 9.5),
    (re.compile(r"execSync\s*\(",                re.I), "rce",  9.5),
    (re.compile(r"child_process",                re.I), "rce",  9.0),
    (re.compile(r"subprocess\.call\s*\(",        re.I), "rce",  9.0),
    (re.compile(r"os\.system\s*\(",              re.I), "rce",  9.5),
    (re.compile(r"Runtime\.getRuntime\(\)\.exec",re.I), "rce",  9.5),
    # LFI
    (re.compile(r"open\s*\(.*\+",               re.I), "lfi",  7.5),
    (re.compile(r"readFile\s*\(",                re.I), "lfi",  7.0),
    (re.compile(r"require\s*\(\s*(req|params)",  re.I), "lfi",  8.0),
    # Deserialization
    (re.compile(r"pickle\.loads\s*\(",           re.I), "deserialization", 9.0),
    (re.compile(r"unserialize\s*\(",             re.I), "deserialization", 9.0),
    (re.compile(r"ObjectInputStream",            re.I), "deserialization", 9.0),
    # SSRF
    (re.compile(r"requests\.get\s*\(.*input",   re.I), "ssrf", 8.0),
    (re.compile(r"urllib\.request\.urlopen\s*\(",re.I), "ssrf", 7.5),
    (re.compile(r"curl_exec\s*\(",              re.I), "ssrf", 7.5),
]

SOURCE_PATTERNS = re.compile(
    r"req\.(query|params|body|headers|cookies)|"
    r"request\.(get|post|form|args)|"
    r"getParameter\s*\(|"
    r"\$_(GET|POST|REQUEST|COOKIE)|"
    # JS frontend sources
    r"location\.(search|hash)|"
    r"document\.URL|"
    r"window\.name|"
    r"document\.referrer|"
    r"\.value|"
    r"getElementById\(|"
    r"querySelector\(|"
    r"URLSearchParams",
    re.I,
)

VULN_LABELS = [
    "vulnerable code with security sink",
    "safe code without vulnerability",
]


class GraphCodeBERT(BaseEncoder):
    """
    Detects dangerous code sinks using:
    1. Fast regex scan (pattern library above)
    2. SecureBERT2.0-code-vuln-detection model for confirmation
    """

    def __init__(self, model_path: str | None = None, device: str | None = None):
        super().__init__(
            model_path=model_path or str(cfg.MODELS_DIR / "secureBERT2-vuln"),
            device=device or cfg.DEVICE,
        )
        self._pipeline = None

    def load(self) -> None:
        log.info(f"[GraphCodeBERT→SB2-vuln] Loading from {self.model_path}")
        self._pipeline = pipeline(
            "text-classification",
            model=self.model_path,
            tokenizer=self.model_path,
            device=0 if self.device == "cuda" else -1,
        )
        log.info("[GraphCodeBERT→SB2-vuln] Ready.")

    def _scan_sinks(self, code: str):
        sink_types: List[str] = []
        details: Dict[str, str] = {}
        has_source = bool(SOURCE_PATTERNS.search(code))

        for lineno, line in enumerate(code.splitlines(), start=1):
            for pattern, s_type, _ in SINK_PATTERNS:
                if pattern.search(line):
                    details[f"L{lineno}"] = line.strip()[:120]
                    if s_type not in sink_types:
                        sink_types.append(s_type)

        return sink_types, details, has_source

    def analyze(self, text: str) -> AnalysisResult:
        self.ensure_loaded()

        sink_types, sinks_detail, has_source = self._scan_sinks(text)
        has_sink  = len(sink_types) > 0
        max_score = 0.0

        for pattern, s_type, score in SINK_PATTERNS:
            if s_type in sink_types:
                max_score = max(max_score, score)

        # Confirmed taint: source + sink
        if has_sink and has_source:
            max_score = min(max_score + 1.0, 10.0)

        # Model confirmation on a code snippet
        confidence = 0.0
        if has_sink:
            try:
                snippet = text[:512]
                out     = self._pipeline(snippet, truncation=True)[0]
                # Label 'vulnerable' means confirmed
                if out["label"] == "vulnerable":
                    confidence = round(float(out["score"]), 4)
                else:
                    # Model thinks it's safe despite sink
                    confidence = 1.0 - round(float(out["score"]), 4)
                    max_score *= 0.7 # Penalize risk score
            except Exception as exc:
                log.debug(f"[GraphCodeBERT→SB2-vuln] Model error: {exc}")

        primary = sink_types[0] if sink_types else "unknown"

        return AnalysisResult(
            risk_score      = round(max_score, 2),
            attack_category = primary,
            has_sink        = has_sink,
            sink_types      = sink_types,
            sinks_detail    = sinks_detail,
            is_malicious    = has_sink,
            confidence      = confidence,
            source_encoder  = "GraphCodeBERT→SB2-vuln",
        )
