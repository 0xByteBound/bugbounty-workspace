"""
tests/test_vuln_graph.py
Unit tests for VulnGraph core operations.
"""
import json
import tempfile
from pathlib import Path

from framework.graphs.vuln_graph import VulnGraph


def make_graph():
    g = VulnGraph(target="example.com")
    return g


def test_add_and_enrich_node():
    g = make_graph()
    node_id = g.add_node("vuln::CVE-2021-44228::api.example.com",
                          "vulnerability", severity="critical")
    g.enrich_node(node_id,
                  ai_risk_score=9.8,
                  ai_category="rce",
                  ai_cves=["CVE-2021-44228"],
                  ai_mitre=["TA0002"])

    attrs = g.G.nodes[node_id]
    assert attrs["ai_risk_score"] == 9.8
    assert attrs["ai_category"]   == "rce"
    assert "CVE-2021-44228" in attrs["ai_cves"]


def test_top_risks_filtering():
    g = make_graph()
    g.add_node("n1", "vulnerability")
    g.enrich_node("n1", ai_risk_score=9.0, label="high")
    g.add_node("n2", "endpoint")
    g.enrich_node("n2", ai_risk_score=3.0, label="low")

    risks = g.top_risks(min_score=5.0)
    assert len(risks) == 1
    assert risks[0]["label"] == "high"


def test_top_risks_sorted():
    g = make_graph()
    for score, name in [(5.0, "a"), (9.0, "b"), (7.0, "c")]:
        g.add_node(name, "vuln", label=name)
        g.enrich_node(name, ai_risk_score=score)

    risks = g.top_risks(min_score=0)
    scores = [r["ai_risk_score"] for r in risks if r["id"] in ("a","b","c")]
    assert scores == sorted(scores, reverse=True)


def test_all_cves_deduplication():
    g = make_graph()
    g.add_node("v1", "vulnerability", cves=["CVE-2021-44228", "CVE-2022-0001"])
    g.enrich_node("v1", ai_cves=["CVE-2021-44228"])  # duplicate
    g.add_node("v2", "vulnerability", cves=["CVE-2023-9999"])

    cves = g.all_cves()
    assert len(cves) == len(set(cves))   # no duplicates
    assert "CVE-2021-44228" in cves


def test_export_and_load(tmp_path):
    g = make_graph()
    g.add_vulnerability("CVE-2021-44228", "api.example.com", severity="critical")

    export_path = tmp_path / "graph.json"
    g.export(export_path)

    assert export_path.exists()
    data = json.loads(export_path.read_text())
    assert "_meta" in data
    assert data["_meta"]["target"] == "example.com"

    g2 = VulnGraph.load(export_path)
    assert g2.G.number_of_nodes() == g.G.number_of_nodes()


def test_stats():
    g = make_graph()
    g.add_subdomain("api.example.com")
    g.add_endpoint("https://api.example.com/v1")
    g.add_node("vuln1", "vulnerability")
    g.enrich_node("vuln1", ai_risk_score=8.5)

    s = g.stats()
    assert s["total_nodes"] >= 3
    assert s["critical_nodes"] == 1


def test_enrich_nonexistent_node_creates_stub():
    g = make_graph()
    # Should not raise; creates a stub node
    g.enrich_node("missing::node", ai_risk_score=5.0)
    assert "missing::node" in g.G
