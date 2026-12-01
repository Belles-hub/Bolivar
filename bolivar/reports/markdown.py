"""Relatório em Markdown.

Log e resposta da IA são texto não confiável. Se virassem Markdown "de verdade",
poderiam criar links ou imagens que, ao abrir o relatório, avisam um servidor de
fora. Por isso o texto é escapado e as evidências ficam em blocos de código.
"""

import re
from datetime import datetime

from bolivar.analysis import TECHNIQUES, Outcome
from bolivar.detection import Alert, related_alerts
from bolivar.detection.rules import PRIORITIES
from bolivar.permissions import propose
from bolivar.reports.terminal import ALIAS, FALSE_POSITIVE, safe

MAX_EVIDENCE_LINES = 20
SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~&])")


def text(value: str, limit: int = 700) -> str:
    """Texto não confiável como texto comum: sem formatação, link ou imagem."""
    clean = safe(" ".join(value.split()), limit)
    clean = SPECIAL.sub(r"\\\1", clean)
    # Endereços viram links sozinhos em muitos leitores; aqui são desarmados.
    return clean.replace("://", "[:]//").replace("www.", "www[.]").replace("@", "[@]")


def code_block(lines: list[str]) -> list[str]:
    """Bloco de código cuja cerca é maior que qualquer sequência de crases dentro dele."""
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence + "text", *lines, fence]


def by_priority(alerts: list[Alert]) -> list[int]:
    """Posições dos alertas, da maior prioridade para a menor; depois, por horário."""
    return sorted(range(len(alerts)), key=lambda i: (
        -PRIORITIES.index(alerts[i].base_priority), alerts[i].events[0].timestamp))


def _explanation(outcome: Outcome) -> list[str]:
    analysis = outcome.analysis
    if analysis is None:
        return [f"**Explicação da IA:** não há ({text(outcome.error or 'motivo desconhecido')})."]

    def show(value: str) -> str:
        return text(ALIAS.sub(lambda m: outcome.aliases.get(m[0], m[0]), value))

    code = analysis.tecnica_mitre
    lines = ["**Explicação da IA** (pode errar; confira nas evidências)", ""]
    if outcome.suggests_false_positive:
        lines += [f"> {FALSE_POSITIVE}. A prioridade da regra não mudou.", ""]
    return lines + [
        f"- Observação: {show(analysis.observacao)}",
        f"- Interpretação: {show(analysis.interpretacao)}",
        f"- Limitações: {show(analysis.limitacoes)}",
        f"- Linhas citadas: {', '.join(map(str, analysis.evidencias))}",
        f"- MITRE ATT&CK: {code} {TECHNIQUES[code]}",
        f"- Prioridade sugerida: {analysis.prioridade}",
        f"- Confiança declarada pela IA (não calibrada): {analysis.confianca:.0%}",
        f"- Recomendação: {show(analysis.recomendacao_defensiva)}",
        f"- Próximo passo: {show(analysis.proximo_passo)}",
    ]


def _alert(index: int, alerts: list[Alert], outcomes: list[Outcome]) -> list[str]:
    alert = alerts[index]
    events = list(dict.fromkeys(alert.events))
    first, last = alert.events[0].timestamp, alert.events[-1].timestamp
    lines = [
        f"## Alerta {index + 1}: {alert.title}",
        "",
        f"- Prioridade (pela regra): **{alert.base_priority}**",
        f"- IP: {text(alert.ip)}",
        f"- Falhas: {alert.failures}, de {first:%d/%m/%Y %H:%M:%S} a {last:%d/%m/%Y %H:%M:%S}",
        f"- Usuários: {', '.join(text(user, 80) for user in alert.users[:10])}",
    ]
    lines += [f"- Relacionado (pela regra): {item.note('IP')}"
              for item in related_alerts(alerts, index)]
    shown = events[-MAX_EVIDENCE_LINES:]
    lines += ["", "**Evidências** (número da linha no arquivo)", ""]
    if len(events) > len(shown):
        lines += [f"{len(events) - len(shown)} linha(s) anteriores omitida(s).", ""]
    lines += code_block([f"{event.line_number}: {safe(event.raw, 300)}" for event in shown])
    if outcomes:
        lines += ["", *_explanation(outcomes[index])]
    lines += ["", "**Ações propostas** (nada é executado por este programa)", ""]
    lines += [f"- nível {int(p.level)}, `{p.action}`: {text(p.target, 80)} ({p.reason})"
              for p in propose(alert)]
    return lines + [""]


def build_report(log_name: str, summary: str, alerts: list[Alert], outcomes: list[Outcome],
                 generated: datetime) -> str:
    order = by_priority(alerts)
    lines = [
        "# Relatório de triagem do Bolívar Trask",
        "",
        "Contém IPs e nomes de usuário reais do log analisado. Revise antes de compartilhar.",
        "",
        f"- Arquivo analisado: {text(log_name, 120)}",
        f"- Gerado em: {generated:%d/%m/%Y %H:%M}",
        f"- {summary}",
        f"- Alertas: {len(alerts)}",
        "",
    ]
    if alerts:
        lines += ["| Alerta | Prioridade | Regra | IP | Falhas |", "|---|---|---|---|---|"]
        lines += [f"| {i + 1} | {alerts[i].base_priority} | {alerts[i].title} | "
                  f"{text(alerts[i].ip)} | {alerts[i].failures} |" for i in order]
        lines.append("")
        for index in order:
            lines += _alert(index, alerts, outcomes)
    else:
        lines += ["Nenhuma regra disparou. Isso não prova que não houve ataque.", ""]
    lines.append("Um alerta é um indício para investigar, não a prova de um ataque.")
    return "\n".join(lines) + "\n"
