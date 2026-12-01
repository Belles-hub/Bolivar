"""Limites do uso de IA, lidos de config/settings.yaml."""

from pydantic import BaseModel, ConfigDict, Field


class AiSettings(BaseModel):
    # extra="forbid": um nome digitado errado vira erro, em vez de ser ignorado.
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    model: str = "openai/gpt-oss-120b"
    reasoning_effort: str | None = "low"
    timeout_seconds: int = Field(30, ge=1, le=120)
    max_attempts: int = Field(2, ge=1, le=3)
    max_input_chars: int = Field(6000, ge=500, le=20000)
    max_evidence_lines: int = Field(6, ge=2, le=20)
    max_alerts: int = Field(10, ge=1, le=50)
    anonymize: bool = True
