"""
framework/utils/logger.py
Centralised logger using Rich for console + file handler.
Degrades gracefully if rich is not installed.
"""
import logging
import sys
from pathlib import Path
from framework.utils.config import cfg

try:
    from rich.logging import RichHandler
    _RICH = True
except ImportError:
    _RICH = False


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(cfg.LOG_LEVEL)

    if _RICH:
        console_handler = RichHandler(rich_tracebacks=True, markup=True, show_path=False)
    else:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(
            logging.Formatter("[%(levelname)s] %(name)s: %(message)s")
        )
    console_handler.setLevel(cfg.LOG_LEVEL)
    logger.addHandler(console_handler)

    try:
        cfg.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(cfg.LOG_FILE)
        file_handler.setLevel(cfg.LOG_LEVEL)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        logger.addHandler(file_handler)
    except Exception:
        pass

    return logger
