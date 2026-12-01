"""Cada ação tem um nível. O nível 3 só acontece com a confirmação de uma pessoa."""

from collections.abc import Callable
from enum import IntEnum, StrEnum


class Level(IntEnum):
    CONSULTA = 0
    ANALISE = 1
    OPERACAO_CONTROLADA = 2
    EXIGE_APROVACAO = 3


ACTIONS = {
    "ler_log": Level.CONSULTA,
    "detectar": Level.ANALISE,
    "analise_simulada": Level.ANALISE,       # MockProvider: nada sai do computador
    "gerar_relatorio": Level.OPERACAO_CONTROLADA,  # grava um arquivo novo, a seu pedido
    "enviar_ia": Level.EXIGE_APROVACAO,      # dados saem do computador
    "bloquear_ip": Level.EXIGE_APROVACAO,    # só proposta: a v1 não executa
    "trocar_senha": Level.EXIGE_APROVACAO,   # só proposta: a v1 não executa
}


class Decision(StrEnum):
    PERMITIDO = "permitido"                    # nível baixo, sem pergunta
    CONFIRMADO = "confirmado"
    CONFIRMADO_POR_OPCAO = "confirmado_por_yes"
    RECUSADO = "recusado"
    NAO_SOLICITADA = "nao_solicitada"          # nem chegou a perguntar
    PROPOSTO = "proposto"                      # registrado, não executado

    @property
    def allows(self) -> bool:
        return self in (Decision.PERMITIDO, Decision.CONFIRMADO, Decision.CONFIRMADO_POR_OPCAO)


def authorize(action: str, confirm: Callable[[], str] | None = None,
              assume_yes: bool = False) -> Decision:
    """'confirm' pergunta e devolve o que a pessoa digitou. Só "s" ou "sim" autorizam."""
    level = ACTIONS[action]  # ação desconhecida é erro, não é permitida por padrão
    if level < Level.EXIGE_APROVACAO:
        return Decision.PERMITIDO
    if assume_yes:
        return Decision.CONFIRMADO_POR_OPCAO
    if confirm is None:
        return Decision.RECUSADO
    try:
        reply = confirm().strip().lower()
    except (EOFError, KeyboardInterrupt):
        return Decision.RECUSADO
    return Decision.CONFIRMADO if reply in ("s", "sim") else Decision.RECUSADO
