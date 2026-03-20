#!/usr/bin/env python3
"""
scripts/download_models.py
Downloads all Cisco AI / SecureBERT 2.0 models (Apache 2.0, no gate).
Run once before first use.

Usage:
  python scripts/download_models.py
  python scripts/download_models.py --models-dir /opt/ai-models
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import click
from transformers import AutoTokenizer, AutoModel, pipeline
from framework.utils.config import cfg
from framework.utils.logger import get_logger

log = get_logger("download_models")

# ── Model registry ────────────────────────────────────────────────────────────
# All Apache 2.0 — no HF token required
MODELS = {
    "secureBERT2": {
        "hf_id":   "cisco-ai/SecureBERT2.0-base",
        "task":    "feature-extraction",
        "desc":    "Base encoder — replaces SecureBERT + CodeBERT",
        "size_mb": 570,
    },
    "secureBERT2-NER": {
        "hf_id":   "cisco-ai/SecureBERT2.0-NER",
        "task":    "ner",
        "desc":    "NER — CVE/IP/malware/TTP extraction (F1=0.945)",
        "size_mb": 570,
    },
    "secureBERT2-vuln": {
        "hf_id":   "cisco-ai/SecureBERT2.0-code-vuln-detection",
        "task":    "text-classification",
        "desc":    "Code vulnerability detection — replaces GraphCodeBERT",
        "size_mb": 570,
    },
}

TOTAL_MB = sum(m["size_mb"] for m in MODELS.values())


@click.command()
@click.option("--models-dir", default=str(cfg.MODELS_DIR), show_default=True,
              help="Directory to save models")
@click.option("--skip-existing/--no-skip-existing", default=True,
              help="Skip models that are already downloaded")
def main(models_dir, skip_existing):
    """
    Download Cisco AI SecureBERT 2.0 models from HuggingFace.

    No token required — all models are Apache 2.0 public.
    Total download: ~{TOTAL_MB} MB
    """
    models_path = Path(models_dir)
    models_path.mkdir(parents=True, exist_ok=True)

    log.info(f"Downloading to: {models_path}")
    log.info(f"Total size: ~{TOTAL_MB} MB")
    log.info("License: Apache 2.0 — no HuggingFace token needed\n")

    for name, info in MODELS.items():
        dest   = models_path / name
        hf_id  = info["hf_id"]

        if skip_existing and dest.exists() and any(dest.iterdir()):
            log.info(f"  ↷  {name} already present — skipping")
            continue

        log.info(f"  ↓  {name}  ({hf_id})  ~{info['size_mb']} MB")
        log.info(f"     {info['desc']}")

        try:
            tok = AutoTokenizer.from_pretrained(hf_id)
            mdl = AutoModel.from_pretrained(hf_id)
            tok.save_pretrained(str(dest))
            mdl.save_pretrained(str(dest))
            log.info(f"     ✔ saved to {dest}\n")
        except Exception as exc:
            log.error(f"     ✗ failed: {exc}\n")
            sys.exit(1)

    log.info("All models downloaded successfully.")
    log.info("")
    log.info("Next steps:")
    log.info("  1. Run recon:  ./scripts/run_recon.sh -t target.com")
    log.info("  2. Run AI:     python scripts/run_ai.py --target target.com")


if __name__ == "__main__":
    main()
