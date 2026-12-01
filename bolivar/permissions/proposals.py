"""Ações sugeridas. São só dados: este programa não tem código que as execute.

Elas vêm da regra que disparou, nunca do texto da IA nem do log.
"""

from dataclasses import dataclass

from bolivar.detection import Alert
from bolivar.permissions.levels import ACTIONS, Level


@dataclass(frozen=True)
class Proposal:
    action: str
    target_kind: str  # "ip" ou "usuario"
    target: str
    reason: str

    @property
    def level(self) -> Level:
        return ACTIONS[self.action]


def propose(alert: Alert) -> list[Proposal]:
    proposals = [Proposal("bloquear_ip", "ip", alert.ip, f"origem do alerta: {alert.title}")]
    if alert.rule == "success_after_failures":
        user = alert.events[-1].user  # a conta em que o login deu certo
        proposals.append(Proposal("trocar_senha", "usuario", user,
                                  "a senha pode ter sido descoberta"))
    return proposals
