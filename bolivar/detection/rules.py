"""As regras de detecção. Mesma entrada, mesmo resultado: sem IA e sem sorte."""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta

from bolivar.detection.config import Rule
from bolivar.ingestion import AuthEvent


# Da menos para a mais urgente. A prioridade base vem da regra, nunca da IA.
PRIORITIES = ("informativo", "baixo", "moderado", "alto", "crítico")
BASE_PRIORITY = {"brute_force_ssh": "moderado", "success_after_failures": "alto"}


@dataclass(frozen=True)
class Alert:
    rule: str
    title: str
    ip: str
    events: tuple[AuthEvent, ...]  # as provas, em ordem de horário

    @property
    def base_priority(self) -> str:
        return BASE_PRIORITY[self.rule]

    @property
    def failures(self) -> int:
        return sum(not event.success for event in self.events)

    @property
    def users(self) -> list[str]:
        return list(dict.fromkeys(event.user for event in self.events))


@dataclass(frozen=True)
class Related:
    """Outro alerta do mesmo IP. Só número, regra e se houve login aceito."""

    number: int  # posição do alerta na tela, começando em 1
    title: str
    successful_login: bool

    def note(self, ip: str) -> str:
        if self.successful_login:
            return f"o mesmo {ip} teve login bem-sucedido no alerta {self.number}"
        return f"o mesmo {ip} também aparece no alerta {self.number} ({self.title})"


def related_alerts(alerts: list[Alert], index: int) -> list[Related]:
    return [Related(number, other.title, any(event.success for event in other.events))
            for number, other in enumerate(alerts, 1)
            if number != index + 1 and other.ip == alerts[index].ip]


def _by_ip(events: list[AuthEvent]) -> dict[str, list[AuthEvent]]:
    groups: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        groups[event.ip].append(event)
    return groups


def brute_force(events: list[AuthEvent], rule: Rule) -> list[Alert]:
    """Muitas falhas do mesmo IP dentro da janela de tempo.

    Um ataque contínuo gera um alerta só: ele termina quando o IP fica
    mais tempo que a janela sem falhar.
    """
    window = timedelta(seconds=rule.window_seconds)
    alerts: list[Alert] = []

    def close(ip: str, episode: list[AuthEvent]) -> None:
        if episode:
            alerts.append(Alert("brute_force_ssh", "Força bruta no SSH", ip, tuple(episode)))

    for ip, group in _by_ip(events).items():
        recent: deque[AuthEvent] = deque()  # janela deslizante
        episode: list[AuthEvent] = []
        for event in (item for item in group if not item.success):
            if episode and event.timestamp - episode[-1].timestamp > window:
                close(ip, episode)
                episode = []
                recent.clear()
            if episode:
                episode.append(event)
                continue
            recent.append(event)
            while event.timestamp - recent[0].timestamp > window:
                recent.popleft()
            if len(recent) >= rule.min_failures:
                episode = list(recent)
        close(ip, episode)
    return alerts


def success_after_failures(events: list[AuthEvent], rule: Rule) -> list[Alert]:
    """Login que deu certo depois de muitas falhas do mesmo IP."""
    window = timedelta(seconds=rule.window_seconds)
    alerts: list[Alert] = []
    for ip, group in _by_ip(events).items():
        failures: deque[AuthEvent] = deque()
        for event in group:
            while failures and event.timestamp - failures[0].timestamp > window:
                failures.popleft()
            if not event.success:
                failures.append(event)
                continue
            if len(failures) >= rule.min_failures:
                alerts.append(Alert(
                    "success_after_failures", "Login bem-sucedido após várias falhas",
                    ip, (*failures, event)))
                failures.clear()  # o próximo login do mesmo IP não repete o alerta
    return alerts


RULES = {"brute_force_ssh": brute_force, "success_after_failures": success_after_failures}


def detect(events: list[AuthEvent], rules: dict[str, Rule]) -> list[Alert]:
    """Aplica as regras ligadas e devolve os alertas em ordem de horário."""
    alerts = [alert for name, function in RULES.items() if rules[name].enabled
              for alert in function(events, rules[name])]
    return sorted(alerts, key=lambda alert: alert.events[0].timestamp)
