"""Limites do uso de IA, lidos de config/settings.yaml."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

AccountName = Annotated[str, StringConstraints(pattern=r"^[a-z_][a-z0-9_-]{0,31}$")]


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
    # Contas que existem em qualquer Linux e vão com o nome real à IA.
    system_accounts: list[AccountName] = Field(default_factory=lambda: ["root"], max_length=50)
