"""
framework/agents/analyzer.py
NLPAnalyzer — unified facade.
Auto-routes inputs to the correct encoder(s), fuses results,
returns a single AnalysisResult per input.
"""
from __future__ import annotations
from typing import Literal
from framework.encoders.base      import AnalysisResult
from framework.encoders.securebert     import SecureBERT
from framework.encoders.securebert_ner import SecureBERTNER
from framework.encoders.codebert       import CodeBERT
from framework.encoders.graphcodebert  import GraphCodeBERT
from framework.utils.config  import cfg
from framework.utils.logger  import get_logger

log = get_logger(__name__)

InputType = Literal["text", "code", "payload", "url"]


class NLPAnalyzer:
    """
    Unified analysis façade.

    Routing rules
    ─────────────
    • "text"    → SecureBERT + SecureBERT-NER  (CVE descriptions, banners, logs)
    • "code"    → CodeBERT + GraphCodeBERT      (JS source, server-side code)
    • "payload" → CodeBERT                      (single payload string)
    • "url"     → CodeBERT                      (single URL / wayback entry)
    """

    def __init__(self, models_dir: str | None = None):
        md = str(models_dir or cfg.MODELS_DIR)
        # Use specific model paths from config if they are relative to MODELS_DIR
        # or just use the config values directly.
        self._securebert     = SecureBERT     (str(cfg.PROJECT_ROOT / cfg.MODEL_SECUREBERT))
        self._securebert_ner = SecureBERTNER  (str(cfg.PROJECT_ROOT / cfg.MODEL_SECUREBERT_NER))
        self._codebert       = CodeBERT       (str(cfg.PROJECT_ROOT / cfg.MODEL_CODEBERT))
        self._graphcodebert  = GraphCodeBERT  (str(cfg.PROJECT_ROOT / cfg.MODEL_GRAPHCODEBERT))

    # ── Public API ───────────────────────────────────────────────────────────

    def analyze(self, text: str, input_type: InputType = "text") -> AnalysisResult:
        """Route and run the appropriate encoders, return fused result."""
        if input_type == "text":
            return self._fuse_text(text)
        elif input_type == "code":
            return self._fuse_code(text)
        elif input_type in ("payload", "url"):
            return self._codebert.analyze(text)
        else:
            raise ValueError(f"Unknown input_type: {input_type!r}")

    # Convenience aliases
    def analyze_text   (self, text: str) -> AnalysisResult: return self.analyze(text, "text")
    def analyze_code   (self, text: str) -> AnalysisResult: return self.analyze(text, "code")
    def analyze_payload(self, text: str) -> AnalysisResult: return self.analyze(text, "payload")
    def analyze_url    (self, text: str) -> AnalysisResult: return self.analyze(text, "url")

    # ── Internal fusion logic ─────────────────────────────────────────────────

    def _fuse_text(self, text: str) -> AnalysisResult:
        """Run SecureBERT + SecureBERT-NER, merge results."""
        r_cls = self._securebert.analyze(text)
        r_ner = self._securebert_ner.analyze(text)

        # Merge: take max risk, combine entities/CVEs
        fused = AnalysisResult(
            risk_score      = max(r_cls.risk_score, r_ner.risk_score),
            attack_category = r_cls.attack_category,
            mitre_tactics   = r_cls.mitre_tactics,
            mitre_tactic_names = r_cls.mitre_tactic_names,
            entities        = r_ner.entities,
            cves            = _unique(r_ner.cves + r_cls.cves),
            is_malicious    = r_cls.is_malicious or r_ner.risk_score > 3,
            confidence      = round((r_cls.confidence + r_ner.confidence) / 2, 4),
            source_encoder  = "SecureBERT+NER",
        )
        if cfg.INCLUDE_RAW:
            fused.raw_output = {"securebert": r_cls.to_dict(), "ner": r_ner.to_dict()}
        return fused

    def _fuse_code(self, code: str) -> AnalysisResult:
        """Run CodeBERT + GraphCodeBERT, merge results."""
        r_cb  = self._codebert.analyze(code)
        r_gcb = self._graphcodebert.analyze(code)

        fused = AnalysisResult(
            risk_score      = max(r_cb.risk_score, r_gcb.risk_score),
            attack_category = r_gcb.attack_category if r_gcb.has_sink else r_cb.attack_category,
            mitre_tactics   = r_cb.mitre_tactics or r_gcb.mitre_tactics,
            mitre_tactic_names = r_cb.mitre_tactic_names or r_gcb.mitre_tactic_names,
            is_malicious    = r_cb.is_malicious or r_gcb.is_malicious,
            has_sink        = r_gcb.has_sink,
            sink_types      = r_gcb.sink_types,
            sinks_detail    = r_gcb.sinks_detail,
            confidence      = round((r_cb.confidence + r_gcb.confidence) / 2, 4),
            source_encoder  = "CodeBERT+GraphCodeBERT",
        )
        if cfg.INCLUDE_RAW:
            fused.raw_output = {"codebert": r_cb.to_dict(), "graphcodebert": r_gcb.to_dict()}
        return fused


def _unique(lst: list) -> list:
    seen = set()
    out  = []
    for x in lst:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
