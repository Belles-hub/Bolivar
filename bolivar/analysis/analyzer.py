"""Pede a explicação de cada alerta. Nenhuma falha daqui esconde um alerta."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from bolivar.analysis.anonymizer import Anonymizer
from bolivar.analysis.prompt import Prompt, build_prompt
from bolivar.analysis.schema import Analysis, InvalidAnswer, parse_answer
from bolivar.analysis.settings import AiSettings
from bolivar.detection import Alert, related_alerts
from bolivar.detection.rules import PRIORITIES
from bolivar.providers import BaseProvider, ProviderError

RETRY_WAIT_SECONDS = 2


@dataclass(frozen=True)
class Outcome:
    """O que a IA acrescentou a um alerta: uma análise ou o motivo de não haver."""

    analysis: Analysis | None = None
    error: str | None = None
    aliases: dict[str, str] = field(default_factory=dict)
    code: str = "nao_enviado"  # resumo fixo, próprio para a auditoria
    attempts: int = 0
    suggests_false_positive: bool = False  # a IA daria prioridade menor que a da regra


def sending_order(alerts: list[Alert], settings: AiSettings) -> list[int]:
    """Posições dos alertas que cabem no limite de quantidade, os mais urgentes primeiro."""
    order = sorted(range(len(alerts)),
                   key=lambda i: -PRIORITIES.index(alerts[i].base_priority))
    return order[:settings.max_alerts]


def fits(prompt: Prompt, settings: AiSettings) -> bool:
    return len(prompt.system) + len(prompt.user) <= settings.max_input_chars


def prepare(alerts: list[Alert], settings: AiSettings,
            anonymizer: Anonymizer | None = None) -> dict[int, Prompt]:
    """Exatamente o que será enviado, por posição do alerta, na ordem de envio.

    A tela de confirmação e o envio usam este mesmo resultado.
    """
    anonymizer = anonymizer or Anonymizer()
    prompts = {i: build_prompt(alerts[i], settings, anonymizer, related_alerts(alerts, i))
               for i in sending_order(alerts, settings)}
    return {i: prompt for i, prompt in prompts.items() if fits(prompt, settings)}


def _analyze(alert: Alert, prompt: Prompt, provider: BaseProvider, settings: AiSettings,
             sleep: Callable[[float], None]) -> tuple[Outcome, bool]:
    """Devolve (resultado, o provedor está fora do ar)."""
    reason, code, unavailable, attempt = "", "", False, 0
    for attempt in range(1, settings.max_attempts + 1):  # número de tentativas é fixo
        try:
            answer = provider.complete(prompt.system, prompt.user)
            analysis = parse_answer(answer, prompt.sent_lines, alert.rule)
            lower = (PRIORITIES.index(analysis.prioridade)
                     < PRIORITIES.index(alert.base_priority))
            return Outcome(analysis=analysis, aliases=prompt.aliases, code="ok",
                           attempts=attempt, suggests_false_positive=lower), False
        except InvalidAnswer as error:
            reason, code, unavailable = f"resposta recusada: {error}", "resposta_recusada", False
        except ProviderError as error:
            reason, code, unavailable = str(error), "provedor_indisponivel", True
            if not error.retryable:
                break
            if attempt < settings.max_attempts:
                sleep(RETRY_WAIT_SECONDS)
        except Exception as error:  # um defeito no provedor não pode sumir com os alertas
            return Outcome(error=f"falha inesperada ({type(error).__name__})",
                           code="falha_inesperada", attempts=attempt), True
    return Outcome(error=reason, code=code, attempts=attempt), unavailable


def analyze_alerts(alerts: list[Alert], provider: BaseProvider, settings: AiSettings,
                   sleep: Callable[[float], None] = time.sleep,
                   prompts: dict[int, Prompt] | None = None) -> list[Outcome]:
    """Um resultado por alerta, na mesma ordem."""
    if prompts is None:
        prompts = prepare(alerts, settings)
    chosen = set(sending_order(alerts, settings))
    outcomes = [Outcome(error="alerta grande demais para enviar (max_input_chars)"
                        if i in chosen else "fora do limite de alertas enviados (max_alerts)")
                for i in range(len(alerts))]
    unavailable = False
    for index, prompt in prompts.items():
        if unavailable:  # não insiste em um provedor que já falhou
            outcomes[index] = Outcome(error="não enviado: o provedor está indisponível")
            continue
        outcomes[index], unavailable = _analyze(
            alerts[index], prompt, provider, settings, sleep)
    return outcomes
