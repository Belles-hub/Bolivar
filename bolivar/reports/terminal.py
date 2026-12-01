"""Texto mostrado no terminal."""

import re
import unicodedata

from bolivar.analysis import TECHNIQUES, Outcome
from bolivar.analysis.prompt import Prompt
from bolivar.detection import Alert, Related
from bolivar.permissions import Proposal

MAX_EVIDENCE = 6
MAX_USERS = 5
MAX_TEXT = 200
MAX_AI_TEXT = 700
ALIAS = re.compile(r"\b(?:ip|usuario)_\d+\b")
FALSE_POSITIVE = "IA sugere possível falso positivo, revise (sugestão não verificada da IA)"


def safe(text: str, limit: int = MAX_TEXT) -> str:
    """Prepara texto vindo do log ou da IA para a tela.

    Caracteres de controle poderiam apagar linhas ou mudar cores no terminal,
    escondendo um alerta. Aqui eles viram texto visível.
    """
    clean = "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)
    return clean if len(clean) <= limit else clean[:limit] + "..."


def format_alert(number: int, alert: Alert, ip_marker: str,
                 related: list[Related] | None = None) -> str:
    events = list(dict.fromkeys(alert.events))  # linhas repetidas aparecem uma vez
    first, last = alert.events[0].timestamp, alert.events[-1].timestamp
    users = ", ".join(safe(user) for user in alert.users[:MAX_USERS])
    if len(alert.users) > MAX_USERS:
        users += f" e mais {len(alert.users) - MAX_USERS}"
    lines = [
        f"[{number}] {alert.title}",
        f"    Prioridade (pela regra): {alert.base_priority}",
        f"    IP: {alert.ip} ({ip_marker} na auditoria)",
        f"    Falhas: {alert.failures}, de {first:%d/%m %H:%M:%S} a {last:%d/%m %H:%M:%S}",
        f"    Usuários: {users}",
        *(f"    Relacionado (pela regra): {item.note('IP')}" for item in related or []),
        "    Evidências (número da linha no arquivo):",
    ]
    shown = events
    if len(events) > MAX_EVIDENCE:
        shown = events[:MAX_EVIDENCE // 2] + events[-MAX_EVIDENCE // 2:]
    for position, event in enumerate(shown):
        if len(events) > MAX_EVIDENCE and position == MAX_EVIDENCE // 2:
            lines.append(f"      ... {len(events) - MAX_EVIDENCE} linha(s) omitida(s) ...")
        lines.append(f"      {event.line_number}: {safe(event.raw)}")
    return "\n".join(lines)


def format_outcome(outcome: Outcome) -> str:
    analysis = outcome.analysis
    if analysis is None:
        return f"    Sem explicação da IA: {safe(outcome.error or 'motivo desconhecido')}"

    def show(text: str) -> str:
        # Os apelidos voltam a ser os valores reais só aqui, no seu computador.
        text = ALIAS.sub(lambda m: outcome.aliases.get(m[0], m[0]), text)
        # Modelos usam espaços especiais (ex.: U+202F), que viram espaço comum.
        # Só no texto da IA: evidências e prévia do envio continuam fiéis.
        text = "".join(" " if unicodedata.category(c) == "Zs" else c for c in text)
        return safe(text, MAX_AI_TEXT)

    code = analysis.tecnica_mitre
    lines = ["    Explicação da IA (pode errar; confira nas evidências):"]
    if outcome.suggests_false_positive:
        lines.append(f"      >> {FALSE_POSITIVE}. A prioridade da regra não mudou.")
    return "\n".join(lines + [
        f"      Observação: {show(analysis.observacao)}",
        f"      Interpretação: {show(analysis.interpretacao)}",
        f"      Limitações: {show(analysis.limitacoes)}",
        f"      Linhas citadas: {', '.join(map(str, analysis.evidencias))}",
        f"      MITRE ATT&CK: {code} {TECHNIQUES[code]}",
        f"      Prioridade sugerida: {analysis.prioridade}",
        f"      Confiança declarada pela IA (não calibrada): {analysis.confianca:.0%}",
        f"      Recomendação: {show(analysis.recomendacao_defensiva)}",
        f"      Próximo passo: {show(analysis.proximo_passo)}",
    ])


def format_proposals(proposals: list[Proposal]) -> str:
    lines = ["    Ações propostas (nada é executado por este programa):"]
    lines += [f"      - [nível {int(p.level)}] {p.action}: {safe(p.target)} ({p.reason})"
              for p in proposals]
    return "\n".join(lines)


def format_payload(prompts: dict[int, Prompt]) -> str:
    """As mensagens que serão enviadas, na íntegra e na ordem de envio."""
    def block(text: str) -> list[str]:
        return [safe(line, 100_000) for line in text.split("\n")]

    first = next(iter(prompts.values()))
    lines = ["--- Instruções (iguais em todos os envios) ---", *block(first.system)]
    for index, prompt in prompts.items():
        lines += ["", f"--- Mensagem do alerta {index + 1} ---", *block(prompt.user)]
    return "\n".join(lines)
