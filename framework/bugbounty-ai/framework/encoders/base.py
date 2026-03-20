"""
framework/encoders/base.py
Abstract base class for all encoder wrappers.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class AnalysisResult:
    """Unified output from any encoder or fused multi-encoder call."""
    risk_score:          float         = 0.0    # 0–10
    attack_category:     str           = "unknown"
    mitre_tactics:       List[str]     = field(default_factory=list)
    mitre_tactic_names:  List[str]     = field(default_factory=list)
    entities:            List[dict]    = field(default_factory=list)  # [{type, value}]
    cves:                List[str]     = field(default_factory=list)  # ["CVE-2024-..."]
    is_malicious:        bool          = False
    has_sink:            bool          = False
    sink_types:          List[str]     = field(default_factory=list)  # ["xss","sqli"]
    sinks_detail:        dict          = field(default_factory=dict)  # {"L12": "eval(user)"}
    confidence:          float         = 0.0    # 0–1, model confidence
    source_encoder:      str           = ""     # which encoder produced this
    raw_output:          Optional[dict]= None   # kept only when INCLUDE_RAW=true

    def to_dict(self) -> dict:
        return {
            "risk_score":         self.risk_score,
            "attack_category":    self.attack_category,
            "mitre_tactics":      self.mitre_tactics,
            "mitre_tactic_names": self.mitre_tactic_names,
            "entities":           self.entities,
            "cves":               self.cves,
            "is_malicious":       self.is_malicious,
            "has_sink":           self.has_sink,
            "sink_types":         self.sink_types,
            "sinks_detail":       self.sinks_detail,
            "confidence":         self.confidence,
            "source_encoder":     self.source_encoder,
        }


class BaseEncoder(ABC):
    """
    All encoder wrappers must inherit from this class and implement
    the `analyze` method.
    """

    def __init__(self, model_path: str, device: str = "auto"):
        self.model_path = model_path
        self.device     = device
        self._loaded    = False

    @abstractmethod
    def load(self) -> None:
        """Load model weights into memory."""
        ...

    @abstractmethod
    def analyze(self, text: str) -> AnalysisResult:
        """Run inference on a single text/code input."""
        ...

    def ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()
            self._loaded = True

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(model={self.model_path}, device={self.device})"
