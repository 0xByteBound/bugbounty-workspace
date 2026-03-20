"""
framework/graphs/vuln_graph.py
VulnGraph — the central knowledge graph enriched by the AI pipeline.

Node types: subdomain | vulnerability | endpoint | port | code_sink
Edge types: HAS_VULN | HAS_ENDPOINT | HAS_PORT | HAS_SINK | RELATED_CVE
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import networkx as nx
from framework.utils.logger import get_logger

log = get_logger(__name__)

NodeType = str   # "subdomain" | "vulnerability" | "endpoint" | "port" | "code_sink"
EdgeType = str   # "HAS_VULN" | "HAS_ENDPOINT" | "HAS_PORT" | "HAS_SINK" | "RELATED_CVE"


class VulnGraph:
    """
    Directed multigraph of penetration-testing findings.
    All AI enrichment is stored as node attributes prefixed with 'ai_'.
    """

    def __init__(self, target: str):
        self.target = target
        self.G: nx.DiGraph = nx.DiGraph()
        # Add root node for the target
        self.G.add_node(target, type="target", label=target)
        log.info(f"[VulnGraph] Initialised for target: {target}")

    # ── Node management ───────────────────────────────────────────────────────

    def add_node(
        self,
        node_id:   str,
        node_type: NodeType,
        **attrs: Any,
    ) -> str:
        """Add or update a node. Returns node_id."""
        if node_id in self.G:
            self.G.nodes[node_id].update(attrs)
        else:
            self.G.add_node(node_id, type=node_type, **attrs)
        return node_id

    def enrich_node(self, node_id: str, **ai_attrs: Any) -> None:
        """Inject AI-derived attributes into an existing node (ai_* prefix)."""
        if node_id not in self.G:
            log.warning(f"[VulnGraph] enrich_node: {node_id!r} does not exist, creating stub.")
            self.G.add_node(node_id, type="unknown")
        self.G.nodes[node_id].update(ai_attrs)

    def add_edge(self, src: str, dst: str, edge_type: EdgeType, **attrs: Any) -> None:
        self.G.add_edge(src, dst, type=edge_type, **attrs)

    # ── Convenience builders ──────────────────────────────────────────────────

    def add_subdomain(self, subdomain: str, **attrs) -> str:
        node_id = f"subdomain::{subdomain}"
        self.add_node(node_id, "subdomain", label=subdomain, **attrs)
        self.add_edge(self.target, node_id, "HAS_SUBDOMAIN")
        return node_id

    def add_vulnerability(self, vuln_id: str, host: str, **attrs) -> str:
        node_id = f"vuln::{vuln_id}::{host}"
        self.add_node(node_id, "vulnerability", label=vuln_id, host=host, **attrs)
        host_node = f"subdomain::{host}"
        if host_node in self.G:
            self.add_edge(host_node, node_id, "HAS_VULN")
        return node_id

    def add_endpoint(self, url: str, **attrs) -> str:
        node_id = f"endpoint::{url}"
        self.add_node(node_id, "endpoint", label=url, url=url, **attrs)
        return node_id

    def add_port(self, ip: str, port: int, proto: str = "tcp", **attrs) -> str:
        node_id = f"port::{ip}::{port}/{proto}"
        self.add_node(node_id, "port", label=f"{ip}:{port}/{proto}",
                      ip=ip, port=port, proto=proto, **attrs)
        return node_id

    def add_code_sink(self, origin_url: str, **attrs) -> str:
        node_id = f"sink::{origin_url}"
        self.add_node(node_id, "code_sink", label=f"sink@{origin_url}",
                      origin_url=origin_url, **attrs)
        ep_node = f"endpoint::{origin_url}"
        if ep_node in self.G:
            self.add_edge(ep_node, node_id, "HAS_SINK")
        return node_id

    # ── Queries ───────────────────────────────────────────────────────────────

    def top_risks(self, min_score: float = 5.0, limit: int = 50) -> List[Dict]:
        """Return nodes sorted by ai_risk_score descending."""
        nodes = [
            {"id": n, **self.G.nodes[n]}
            for n in self.G
            if self.G.nodes[n].get("ai_risk_score", 0) >= min_score
        ]
        return sorted(nodes, key=lambda x: x.get("ai_risk_score", 0), reverse=True)[:limit]

    def all_cves(self) -> List[str]:
        """Collect all CVE IDs across the graph (tool + AI extracted)."""
        cves = set()
        for _, attrs in self.G.nodes(data=True):
            for key in ("cves", "ai_cves"):
                for cve in attrs.get(key, []):
                    cves.add(cve)
        return sorted(cves)

    def nodes_by_type(self, node_type: NodeType) -> List[Dict]:
        return [
            {"id": n, **self.G.nodes[n]}
            for n in self.G
            if self.G.nodes[n].get("type") == node_type
        ]

    def stats(self) -> Dict:
        counts = {}
        for _, attrs in self.G.nodes(data=True):
            t = attrs.get("type", "unknown")
            counts[t] = counts.get(t, 0) + 1
        return {
            "target":     self.target,
            "total_nodes": self.G.number_of_nodes(),
            "total_edges": self.G.number_of_edges(),
            "by_type":     counts,
            "critical_nodes": len(self.top_risks(min_score=8.0)),
            "all_cves":    len(self.all_cves()),
        }

    # ── Serialisation ─────────────────────────────────────────────────────────

    def export(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = nx.node_link_data(self.G)
        data["_meta"] = self.stats()
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        log.info(f"[VulnGraph] Exported to {path}  ({self.G.number_of_nodes()} nodes)")

    @classmethod
    def load(cls, path: str | Path) -> "VulnGraph":
        with open(path) as f:
            data = json.load(f)
        target = data.get("_meta", {}).get("target", "unknown")
        vg = cls(target)
        vg.G = nx.node_link_graph(data)
        log.info(f"[VulnGraph] Loaded from {path}  ({vg.G.number_of_nodes()} nodes)")
        return vg
