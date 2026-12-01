"""Confere a resposta da IA. O que não passa aqui é descartado inteiro."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from bolivar.analysis.mitre import ALLOWED_BY_RULE
from bolivar.detection.rules import PRIORITIES

MAX_ANSWER_CHARS = 20_000
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=600)]


class InvalidAnswer(Exception):
    """A resposta da IA não segue o formato ou contradiz os dados."""


class Analysis(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    observacao: Text
    evidencias: list[int] = Field(min_length=1, max_length=20)
    interpretacao: Text
    limitacoes: Text
    confianca: float = Field(ge=0, le=1)
    prioridade: Literal["informativo", "baixo", "moderado", "alto", "crítico"]
    tecnica_mitre: str
    recomendacao_defensiva: Text
    proximo_passo: Text


def parse_answer(text: str, sent_lines: frozenset[int], rule: str, base_priority: str) -> Analysis:
    if len(text) > MAX_ANSWER_CHARS:
        raise InvalidAnswer("resposta grande demais")
    try:
        analysis = Analysis.model_validate_json(text)
    except ValidationError as error:
        # Só os nomes dos campos: o conteúdo recusado não volta para a tela.
        fields = {str(item["loc"][0])[:40] if item["loc"] else "JSON" for item in error.errors()}
        raise InvalidAnswer(f"fora do formato ({', '.join(sorted(fields)[:5])})") from None
    if not set(analysis.evidencias) <= sent_lines:
        raise InvalidAnswer("citou linha que não está no alerta")
    if analysis.tecnica_mitre not in ALLOWED_BY_RULE[rule]:
        raise InvalidAnswer("técnica MITRE fora da lista permitida")
    if PRIORITIES.index(analysis.prioridade) < PRIORITIES.index(base_priority):
        raise InvalidAnswer("tentou rebaixar a prioridade definida pela regra")
    return analysis
