"""Pede a explicação de cada alerta. Nenhuma falha daqui esconde um alerta."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from bolivar.analysis.prompt import Prompt, build_prompt
from bolivar.analysis.schema import Analysis, InvalidAnswer, parse_answer
from bolivar.analysis.settings import AiSettings
from bolivar.detection import Alert
from bolivar.detection.rules import PRIORITIES
from bolivar.providers import BaseProvider, ProviderError

RETRY_WAIT_SECONDS = 2


@dataclass(frozen=True)
class Outcome:
    """O que a IA acrescentou a um alerta: uma análise ou o motivo de não haver."""

    analysis: Analysis | None = None
    error: str | None = None
    aliases: dict[str, str] = field(default_factory=dict)


def sending_order(alerts: list[Alert], settings: AiSettings) -> list[int]:
    """Posições dos alertas que serão enviados, os mais urgentes primeiro."""
    order = sorted(range(len(alerts)),
                   key=lambda i: -PRIORITIES.index(alerts[i].base_priority))
    return order[:settings.max_alerts]


def fits(prompt: Prompt, settings: AiSettings) -> bool:
    return len(prompt.system) + len(prompt.user) <= settings.max_input_chars


def _analyze(alert: Alert, provider: BaseProvider, settings: AiSettings,
             sleep: Callable[[float], None]) -> tuple[Outcome, bool]:
    """Devolve (resultado, o provedor está fora do ar)."""
    prompt = build_prompt(alert, settings)
    if not fits(prompt, settings):
        return Outcome(error="alerta grande demais para enviar (max_input_chars)"), False

    reason, unavailable = "", False
    for attempt in range(1, settings.max_attempts + 1):  # número de tentativas é fixo
        try:
            answer = provider.complete(prompt.system, prompt.user)
            analysis = parse_answer(answer, prompt.sent_lines, alert.rule, alert.base_priority)
            return Outcome(analysis=analysis, aliases=prompt.aliases), False
        except InvalidAnswer as error:
            reason, unavailable = f"resposta recusada: {error}", False
        except ProviderError as error:
            reason, unavailable = str(error), True
            if not error.retryable:
                break
            if attempt < settings.max_attempts:
                sleep(RETRY_WAIT_SECONDS)
        except Exception as error:  # um defeito no provedor não pode sumir com os alertas
            return Outcome(error=f"falha inesperada ({type(error).__name__})"), True
    return Outcome(error=reason), unavailable


def analyze_alerts(alerts: list[Alert], provider: BaseProvider, settings: AiSettings,
                   sleep: Callable[[float], None] = time.sleep) -> list[Outcome]:
    """Um resultado por alerta, na mesma ordem. Os mais urgentes são enviados primeiro."""
    outcomes = [Outcome(error="fora do limite de alertas enviados (max_alerts)")] * len(alerts)
    unavailable = False
    for index in sending_order(alerts, settings):
        if unavailable:  # não insiste em um provedor que já falhou
            outcomes[index] = Outcome(error="não enviado: o provedor está indisponível")
            continue
        outcomes[index], unavailable = _analyze(alerts[index], provider, settings, sleep)
    return outcomes
