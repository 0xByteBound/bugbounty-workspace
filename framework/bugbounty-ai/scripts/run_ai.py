#!/usr/bin/env python3
"""
scripts/run_ai.py
═══════════════════════════════════════════════════════════════════
AI Pentest Framework — Main Entry Point
Bug Bounty Edition · Kali Linux 2025

Usage:
  python scripts/run_ai.py --target target.com --recon-dir recon/

Run `python scripts/run_ai.py --help` for full options.
═══════════════════════════════════════════════════════════════════
"""
import sys
import json
from pathlib import Path

# Allow running from project root without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import click
from rich.console import Console
from rich.table   import Table
from rich.panel   import Panel
from rich         import box

from framework.graphs.vuln_graph import VulnGraph
from framework.graphs.enricher   import GraphEnricher
from framework.utils.config      import cfg
from framework.utils.logger      import get_logger

log     = get_logger("run_ai")
console = Console()

BANNER = """
[bold purple]
  █████╗ ██╗    ██████╗ ███████╗███╗  ██╗████████╗███████╗███████╗████████╗
 ██╔══██╗██║    ██╔══██╗██╔════╝████╗ ██║╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝
 ███████║██║    ██████╔╝█████╗  ██╔██╗██║   ██║   █████╗  ███████╗   ██║   
 ██╔══██║██║    ██╔═══╝ ██╔══╝  ██║╚████║   ██║   ██╔══╝  ╚════██║   ██║   
 ██║  ██║██║    ██║     ███████╗██║ ╚███║   ██║   ███████╗███████║   ██║   
 ╚═╝  ╚═╝╚═╝   ╚═╝     ╚══════╝╚═╝  ╚══╝   ╚═╝   ╚══════╝╚══════╝   ╚═╝   
[/bold purple]
[dim]  SecureBERT · SecureBERT-NER · CodeBERT · GraphCodeBERT → VulnGraph[/dim]
"""


@click.command()
@click.option("--target",      required=True,                        help="Target domain or IP")
@click.option("--recon-dir",   default="recon/",   show_default=True, help="Directory with recon outputs")
@click.option("--models-dir",  default=None,                         help="Directory with downloaded models")
@click.option("--output-dir",  default="reports/", show_default=True, help="Output directory for reports")
@click.option("--min-risk",    default=cfg.MIN_RISK_SCORE, show_default=True,
              help="Minimum ai_risk_score to display/report")
@click.option("--report",      default=cfg.REPORT_FORMAT,
              type=click.Choice(["json", "html", "both"]),
              show_default=True, help="Report format")
@click.option("--verbose", "-v", is_flag=True, help="Verbose logging")
def main(target, recon_dir, models_dir, output_dir, min_risk, report, verbose):
    """
    Run the full AI enrichment pipeline on recon outputs.

    After running your tools (nuclei, nmap, httpx, gau, katana…)
    and saving their outputs to --recon-dir sub-directories,
    this command ingests everything, runs the NLP encoders,
    and exports an enriched VulnGraph.
    """
    if verbose:
        import logging
        logging.getLogger().setLevel("DEBUG")

    console.print(BANNER)
    console.print(Panel(
        f"[bold green]Target:[/bold green] {target}\n"
        f"[bold cyan]Recon dir:[/bold cyan] {recon_dir}\n"
        f"[bold yellow]Min risk:[/bold yellow] {min_risk}",
        title="[bold]Configuration[/bold]",
        box=box.ROUNDED,
    ))

    # ── Build graph ──────────────────────────────────────────
    graph    = VulnGraph(target=target)
    enricher = GraphEnricher(graph, models_dir=models_dir)

    console.print("\n[bold]Ingesting recon files…[/bold]")
    enricher.ingest_all(recon_dir)

    console.print("\n[bold]Running AI pipeline (second pass)…[/bold]")
    enricher.run_ai_pipeline()

    # ── Stats ────────────────────────────────────────────────
    stats = graph.stats()
    console.print(Panel(
        f"Total nodes : [bold]{stats['total_nodes']}[/bold]\n"
        f"Total edges : [bold]{stats['total_edges']}[/bold]\n"
        f"Critical    : [bold red]{stats['critical_nodes']}[/bold red]\n"
        f"CVEs found  : [bold yellow]{stats['all_cves']}[/bold yellow]",
        title="[bold]Graph Stats[/bold]",
        box=box.SIMPLE_HEAD,
    ))

    # ── Top risks table ──────────────────────────────────────
    risks = graph.top_risks(min_score=min_risk, limit=30)
    if risks:
        tbl = Table(title=f"Top Findings  (risk ≥ {min_risk})",
                    box=box.MINIMAL_DOUBLE_HEAD, show_lines=True)
        tbl.add_column("Score",    style="bold red",    width=7)
        tbl.add_column("Category", style="bold yellow", width=16)
        tbl.add_column("Node",     style="cyan",        width=50)
        tbl.add_column("CVEs",     style="green",       width=22)
        tbl.add_column("MITRE",    style="dim",         width=18)

        for node in risks:
            cves  = ", ".join(node.get("ai_cves", [])[:3]) or "-"
            mitre = ", ".join(node.get("ai_mitre", [])[:2]) or "-"
            tbl.add_row(
                str(node.get("ai_risk_score", "?")),
                node.get("ai_category", "unknown"),
                node.get("label", node["id"])[:50],
                cves,
                mitre,
            )
        console.print(tbl)
    else:
        console.print(f"[yellow]No findings above risk score {min_risk}.[/yellow]")

    # ── Export ───────────────────────────────────────────────
    out_dir = Path(output_dir)
    json_path = out_dir / "enriched" / f"{target}.json"
    graph.export(json_path)
    console.print(f"\n[bold green]✔[/bold green] Graph exported → [cyan]{json_path}[/cyan]")

    if report in ("html", "both"):
        html_path = out_dir / "final" / f"report_{target}.html"
        _generate_html_report(graph, risks, html_path, target, stats)
        console.print(f"[bold green]✔[/bold green] HTML report  → [cyan]{html_path}[/cyan]")

    console.print("\n[bold green]Done.[/bold green]")


def _generate_html_report(graph: VulnGraph, risks: list, path: Path, target: str, stats: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = ""
    for n in risks:
        severity_colour = {
            "critical": "#ff5252", "high": "#ff9800",
            "medium": "#ffeb3b",   "low": "#69f0ae", "info": "#90caf9"
        }.get(n.get("severity", "info"), "#aaa")

        rows += f"""
        <tr>
          <td style="color:{severity_colour};font-weight:bold">{n.get('ai_risk_score', 0):.1f}</td>
          <td><code>{n.get('ai_category','?')}</code></td>
          <td style="word-break:break-all">{n.get('label', n['id'])[:80]}</td>
          <td>{', '.join(n.get('ai_cves',[])[:3]) or '—'}</td>
          <td>{', '.join(n.get('ai_mitre',[])[:2]) or '—'}</td>
          <td style="color:{severity_colour}">{n.get('severity','info').upper()}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AI Pentest Report — {target}</title>
<style>
  body{{background:#0d0d1a;color:#e0e0ff;font-family:'JetBrains Mono',monospace;margin:2rem}}
  h1{{color:#6c3ff5}} h2{{color:#90caf9;border-bottom:1px solid #2a2a4a;padding-bottom:.3rem}}
  table{{border-collapse:collapse;width:100%;margin-top:1rem}}
  th{{background:#1a1a3a;color:#aaa;padding:.6rem 1rem;text-align:left;font-size:.85rem}}
  td{{padding:.5rem 1rem;border-bottom:1px solid #1a1a3a;font-size:.85rem}}
  tr:hover td{{background:#1a1a2e}}
  .stat{{display:inline-block;background:#1a1a3a;border:1px solid #3a3a7a;
         border-radius:8px;padding:.8rem 1.5rem;margin:.4rem;min-width:120px;text-align:center}}
  .stat-val{{font-size:1.8rem;font-weight:bold;color:#6c3ff5}}
  .stat-lbl{{font-size:.8rem;color:#777;margin-top:.2rem}}
  code{{background:#1a1a3a;padding:.1rem .4rem;border-radius:3px;color:#a0ffa0}}
</style>
</head>
<body>
<h1>&#128737; AI Pentest Report</h1>
<p style="color:#777">Target: <strong style="color:#fff">{target}</strong></p>

<h2>Summary</h2>
<div>
  <div class="stat"><div class="stat-val">{stats['total_nodes']}</div><div class="stat-lbl">Total Nodes</div></div>
  <div class="stat"><div class="stat-val" style="color:#ff5252">{stats['critical_nodes']}</div><div class="stat-lbl">Critical</div></div>
  <div class="stat"><div class="stat-val" style="color:#ffeb3b">{stats['all_cves']}</div><div class="stat-lbl">CVEs Found</div></div>
</div>

<h2>Top Findings</h2>
<table>
  <thead><tr>
    <th>Score</th><th>Category</th><th>Node</th>
    <th>CVEs</th><th>MITRE</th><th>Severity</th>
  </tr></thead>
  <tbody>{rows}</tbody>
</table>

<p style="color:#444;margin-top:3rem;font-size:.75rem">
  Generated by AI Pentest Framework · SecureBERT · CodeBERT · GraphCodeBERT
</p>
</body></html>"""

    path.write_text(html)


if __name__ == "__main__":
    main()
