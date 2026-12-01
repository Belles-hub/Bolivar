"""Log de auditoria em JSON Lines (um objeto JSON por linha).

Não há campo de texto livre: só valores de listas fixas, números e apelidos.
Assim, IPs, usuários, chaves e mensagens de erro não têm por onde entrar.
"""

import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from bolivar.permissions import ACTIONS, Decision

RESULTS = {"ok", "erro_de_entrada", "resposta_recusada", "provedor_indisponivel",
           "falha_inesperada", "nao_enviado", "nao_executado"}
TOOLS = {"auth_log", "brute_force_ssh", "success_after_failures", "mock", "groq", "relatorio"}
MARKER = re.compile(r"^(ip|usuario)_\d+$")


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.run = secrets.token_hex(4)  # agrupa as linhas de uma mesma execução
        self.failed = False

    def record(self, action: str, decision: Decision, result: str, *, tool: str,
               target: str | None = None, count: int | None = None) -> bool:
        """Grava uma linha. Devolve False se não foi possível gravar."""
        if result not in RESULTS or tool not in TOOLS:
            raise ValueError("resultado ou ferramenta fora da lista da auditoria")
        if target is not None and not MARKER.match(target):
            raise ValueError("a auditoria só aceita apelidos como alvo")
        if count is not None and type(count) is not int:
            raise ValueError("a contagem da auditoria precisa ser um número")
        entry = {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "execucao": self.run,
            "acao": action,
            "nivel": int(ACTIONS[action]),
            "decisao": Decision(decision).value,
            "resultado": result,
            "ferramenta": tool,
        }
        if target is not None:
            entry["alvo"] = target
        if count is not None:
            entry["quantidade"] = count
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\n")
        except OSError:
            self.failed = True
            return False
        return True
