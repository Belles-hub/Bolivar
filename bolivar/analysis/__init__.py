"""Interpretação dos alertas por IA. A detecção não passa por aqui."""

from bolivar.analysis.analyzer import Outcome, analyze_alerts
from bolivar.analysis.mitre import TECHNIQUES
from bolivar.analysis.schema import Analysis, InvalidAnswer
from bolivar.analysis.settings import AiSettings

__all__ = ["TECHNIQUES", "AiSettings", "Analysis", "InvalidAnswer", "Outcome", "analyze_alerts"]
