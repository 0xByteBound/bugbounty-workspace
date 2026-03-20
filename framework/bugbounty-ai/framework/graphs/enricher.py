"""
framework/graphs/enricher.py
GraphEnricher — routes each recon input to the correct analyzer
and injects AnalysisResult attributes back into VulnGraph nodes.
"""
from __future__ import annotations
import glob
from pathlib import Path
from typing import List

from framework.graphs.vuln_graph import VulnGraph
from framework.agents.analyzer   import NLPAnalyzer
from framework.utils.parsers     import (
    parse_nuclei, parse_nmap, parse_httpx, parse_wayback,
    parse_js, parse_cve, parse_log, parse_payloads, parse_har,
)
from framework.utils.config import cfg
from framework.utils.logger import get_logger

log = get_logger(__name__)


class GraphEnricher:
    """
    Ingests parsed recon files, creates VulnGraph nodes,
    and enriches them with AI-derived attributes.
    """

    def __init__(self, graph: VulnGraph, models_dir: str | None = None):
        self.graph = graph
        self.nlp   = NLPAnalyzer(models_dir or cfg.MODELS_DIR)
        self._routes = {
            "nuclei":   self.enrich_from_nuclei,
            "nmap":     self.enrich_from_nmap,
            "httpx":    self.enrich_from_httpx,
            "wayback":  self.enrich_from_wayback,
            "js":       self.enrich_from_js_code,
            "cve":      self.analyze_cve,
            "logs":     self.enrich_from_log,
            "payloads": self.enrich_payload,
            "har":      self.enrich_from_har,
        }

    def ingest(self, source: str, filepath: str) -> None:
        """Dispatch a single file to the correct enricher method."""
        handler = self._routes.get(source)
        if handler is None:
            log.warning(f"[Enricher] No handler for source: {source!r}")
            return
        try:
            handler(filepath)
        except Exception as exc:
            log.error(f"[Enricher] Error processing {filepath}: {exc}", exc_info=True)

    def ingest_all(self, recon_dir: str | Path) -> None:
        """
        Convenience: scan all sub-directories under recon_dir
        and process every recognised file automatically.
        """
        rd = Path(recon_dir)
        patterns = {
            "nuclei":   "nuclei/*.jsonl",
            "nmap":     "nmap/*.xml",
            "httpx":    "httpx/*.json",
            "wayback":  "wayback/*.txt",
            "js":       "js/*.js",
            "cve":      "cve/*.json",
            "logs":     "logs/*.log",
            "payloads": "payloads/*.txt",
            "har":      "burp/*.har",
        }
        for source, pattern in patterns.items():
            for filepath in sorted(rd.glob(pattern)):
                log.info(f"[Enricher] → {source}: {filepath.name}")
                self.ingest(source, str(filepath))

    # ── Per-source enrichers ──────────────────────────────────────────────────

    def enrich_from_nuclei(self, path: str) -> None:
        for finding in parse_nuclei(path):
            node_id = self.graph.add_vulnerability(
                finding["template_id"],
                finding["host"],
                severity=finding["severity"],
                cves=finding["tags"],
                matched_at=finding["matched_at"],
            )
            text = f"{finding['name']} {finding['description']}"
            result = self.nlp.analyze_text(text)
            self.graph.enrich_node(
                node_id,
                ai_risk_score      = result.risk_score,
                ai_category        = result.attack_category,
                ai_mitre           = result.mitre_tactics,
                ai_mitre_names     = result.mitre_tactic_names,
                ai_cves            = result.cves,
                ai_entities        = result.entities,
                ai_is_malicious    = result.is_malicious,
            )
            self._maybe_escalate(node_id, result.risk_score)

    def enrich_from_nmap(self, path: str) -> None:
        for port_rec in parse_nmap(path):
            node_id = self.graph.add_port(
                port_rec["ip"],
                port_rec["port"],
                port_rec["protocol"],
                service=port_rec["service"],
                product=port_rec["product"],
                version=port_rec["version"],
                banner=port_rec["banner"],
            )
            text = (
                f"{port_rec['service']} {port_rec['product']} "
                f"{port_rec['version']} {port_rec['banner']}"
            )
            result = self.nlp.analyze_text(text)
            self.graph.enrich_node(
                node_id,
                ai_risk_score  = result.risk_score,
                ai_cves        = result.cves,
                ai_entities    = result.entities,
                ai_category    = result.attack_category,
            )

    def enrich_from_httpx(self, path: str) -> None:
        for ep in parse_httpx(path):
            node_id = self.graph.add_endpoint(
                ep["url"],
                status_code    = ep["status_code"],
                title          = ep["title"],
                server         = ep["server"],
                tech           = ep["tech"],
                content_length = ep["content_length"],
            )
            text = f"{ep['title']} {ep['server']} {' '.join(ep['tech'])}"
            result = self.nlp.analyze_text(text)
            self.graph.enrich_node(
                node_id,
                ai_risk_score = result.risk_score,
                ai_category   = result.attack_category,
                ai_analysis   = result.to_dict(),
                flagged       = result.risk_score >= cfg.MIN_RISK_SCORE,
            )

    def enrich_from_wayback(self, path: str) -> None:
        for rec in parse_wayback(path):
            node_id = self.graph.add_endpoint(rec["url"], params=rec["params"])
            result  = self.nlp.analyze_url(rec["url"])
            self.graph.enrich_node(
                node_id,
                ai_risk_score = result.risk_score,
                ai_category   = result.attack_category,
                ai_is_malicious = result.is_malicious,
            )

    def enrich_from_js_code(self, path: str) -> None:
        rec     = parse_js(path)
        node_id = self.graph.add_code_sink(
            path,
            source_file=path,
        )
        result  = self.nlp.analyze_code(rec["content"])
        self.graph.enrich_node(
            node_id,
            ai_has_sink    = result.has_sink,
            ai_sink_types  = result.sink_types,
            ai_sinks_detail= result.sinks_detail,
            ai_risk_score  = result.risk_score,
            ai_category    = result.attack_category,
            source         = "graphcodebert",
        )

    def analyze_cve(self, path: str) -> None:
        for cve_rec in parse_cve(path):
            node_id = self.graph.add_vulnerability(
                cve_rec["cve_id"],
                "osint",
                severity   = _cvss_to_severity(cve_rec["cvss_score"]),
                cves       = [cve_rec["cve_id"]],
                cvss_score = cve_rec["cvss_score"],
                published  = cve_rec["published"],
            )
            result = self.nlp.analyze_text(cve_rec["description"])
            self.graph.enrich_node(
                node_id,
                ai_risk_score = result.risk_score,
                ai_category   = result.attack_category,
                ai_mitre      = result.mitre_tactics,
                ai_cves       = result.cves,
                ai_entities   = result.entities,
            )

    def enrich_from_log(self, path: str) -> None:
        for rec in parse_log(path):
            node_id = f"log_hit::{path}::L{rec['line']}"
            self.graph.add_node(node_id, "log_hit",
                label   = f"suspicious log line {rec['line']}",
                content = rec["content"],
                file    = path,
            )
            result = self.nlp.analyze_payload(rec["content"])
            self.graph.enrich_node(
                node_id,
                ai_risk_score = result.risk_score,
                ai_category   = result.attack_category,
                ai_is_malicious = result.is_malicious,
            )

    def enrich_payload(self, path: str) -> None:
        for rec in parse_payloads(path):
            node_id = f"payload::{hash(rec['payload']) & 0xFFFFFF}"
            self.graph.add_node(node_id, "payload",
                label   = rec["payload"][:80],
                payload = rec["payload"],
            )
            result = self.nlp.analyze_payload(rec["payload"])
            self.graph.enrich_node(
                node_id,
                ai_risk_score  = result.risk_score,
                ai_category    = result.attack_category,
                ai_is_malicious= result.is_malicious,
                ai_confidence  = result.confidence,
            )


    def enrich_from_har(self, path: str) -> None:
        """
        Ingests Burp Suite / Caido HAR export.
        Each request/response pair becomes a node with security labels.
        """
        for rec in parse_har(path):
            url      = rec["url"]
            method   = rec["method"]
            status   = rec["status_code"]
            findings = rec["findings"]
            risk     = rec["risk"]

            node_id = f"har::{method}::{url}"

            # Determina categoria principal
            category = findings[0] if findings else "recon"

            self.graph.add_node(node_id, "har_request",
                url            = url,
                method         = method,
                status_code    = status,
                mime_type      = rec["mime_type"],
                is_authenticated = rec["is_authenticated"],
                findings       = findings,
                exposed_headers= rec["exposed_headers"],
                resp_body_snippet = rec["resp_body"][:500] if rec["resp_body"] else "",
                severity       = _cvss_to_severity(risk),
                timestamp      = rec["timestamp"],
            )

            self.graph.enrich_node(
                node_id,
                ai_risk_score  = risk,
                ai_category    = category,
                ai_is_malicious= risk >= 5.0,
                ai_findings    = findings,
            )

            if findings:
                log.info(
                    f"[HAR] {method} {status} {url[:60]} → {findings} (risk={risk})"
                )

    # ── Post-processing ───────────────────────────────────────────────────────

    def run_ai_pipeline(self) -> None:
        """
        Second pass: fuse scores and escalate severity where AI risk > tool severity.
        Called after all ingest() calls are complete.
        """
        escalated = 0
        for node_id in self.graph.G:
            n = self.graph.G.nodes[node_id]
            score = n.get("ai_risk_score", 0)
            if score >= cfg.CRITICAL_ESCALATION_THRESHOLD and n.get("severity") != "critical":
                n["severity"] = "critical"
                n["severity_escalated_by_ai"] = True
                escalated += 1
        if escalated:
            log.info(f"[Enricher] Severity escalated on {escalated} node(s) by AI.")

    def _maybe_escalate(self, node_id: str, risk_score: float) -> None:
        if risk_score >= cfg.CRITICAL_ESCALATION_THRESHOLD:
            self.graph.G.nodes[node_id]["severity"] = "critical"
            self.graph.G.nodes[node_id]["severity_escalated_by_ai"] = True


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    if score > 0.0:  return "low"
    return "info"
