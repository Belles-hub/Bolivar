"""Provedor de mentira, sem internet: para testes e demonstração."""

import json
import re
from collections.abc import Callable

from bolivar.providers.base import BaseProvider

Responder = Callable[[str, str], str]
DATA_BLOCK = re.compile(r"<dados_(\w+)>\n(.*)\n</dados_\1>", re.DOTALL)


def read_data(user: str) -> dict:
    """Lê o bloco de dados do prompt."""
    match = DATA_BLOCK.search(user)
    if not match:
        raise ValueError("prompt sem bloco de dados")
    return json.loads(match[2])


def simulated_answer(system: str, user: str) -> str:
    """Resposta válida e claramente marcada como simulada."""
    data = read_data(user)
    return json.dumps({
        "observacao": f"[SIMULADO] {data['regra']}: {data['total_de_falhas']} falha(s) "
                      f"vindas de {data['ip']}.",
        "evidencias": [event["linha"] for event in data["eventos"]],
        "interpretacao": "[SIMULADO] Nenhuma IA foi consultada.",
        "limitacoes": "[SIMULADO] Texto fixo, que não analisa os dados.",
        "confianca": 0.0,
        "prioridade": data["prioridade_da_regra"],
        "tecnica_mitre": data["tecnicas_permitidas"][0]["id"],
        "recomendacao_defensiva": "[SIMULADO] Revisar as linhas citadas.",
        "proximo_passo": "[SIMULADO] Usar um provedor real.",
    })


class MockProvider(BaseProvider):
    """'response' pode ser um texto fixo, uma função ou um erro a levantar."""

    name = "mock"

    def __init__(self, response: str | Responder | Exception | None = None) -> None:
        self.response = simulated_answer if response is None else response
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if isinstance(self.response, Exception):
            raise self.response
        if isinstance(self.response, str):
            return self.response
        return self.response(system, user)
