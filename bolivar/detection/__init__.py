"""Detecção por regras fixas, sem IA."""

from bolivar.detection.config import ConfigError, Rule, load_rules
from bolivar.detection.rules import Alert, detect

__all__ = ["Alert", "ConfigError", "Rule", "detect", "load_rules"]
