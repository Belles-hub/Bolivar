"""Registro de eventos do Bolívar em logs/bolivar.log."""

import logging
from logging.handlers import RotatingFileHandler

from config import ROOT


def setup_logger():
    log_dir = ROOT / "logs"
    log_dir.mkdir(exist_ok=True)

    logger = logging.getLogger("bolivar")
    if not logger.handlers:
        # No máximo 4 arquivos de 1 MB, para o log não crescer sem limite.
        handler = RotatingFileHandler(
            log_dir / "bolivar.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
