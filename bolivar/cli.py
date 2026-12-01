"""Linha de comando: bolivar analyze caminho/do/log --rules config/rules.yaml"""

import argparse
import sys
from pathlib import Path

from bolivar.detection import Alert, ConfigError, detect, load_rules
from bolivar.ingestion import IngestionError, parse_auth_log

MAX_EVIDENCE = 6
MAX_USERS = 5
MAX_TEXT = 200


def safe(text: str) -> str:
    """Prepara texto vindo do log para a tela.

    Caracteres de controle poderiam apagar linhas ou mudar cores no terminal,
    escondendo um alerta. Aqui eles viram texto visível.
    """
    clean = "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)
    return clean if len(clean) <= MAX_TEXT else clean[:MAX_TEXT] + "..."


def format_alert(number: int, alert: Alert) -> str:
    events = list(dict.fromkeys(alert.events))  # linhas repetidas aparecem uma vez
    first, last = alert.events[0].timestamp, alert.events[-1].timestamp
    users = ", ".join(safe(user) for user in alert.users[:MAX_USERS])
    if len(alert.users) > MAX_USERS:
        users += f" e mais {len(alert.users) - MAX_USERS}"
    lines = [
        f"[{number}] {alert.title}",
        f"    IP: {alert.ip}",
        f"    Falhas: {alert.failures}, de {first:%d/%m %H:%M:%S} a {last:%d/%m %H:%M:%S}",
        f"    Usuários: {users}",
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


def analyze(log: Path, rules_file: Path, year: int | None) -> str:
    rules = load_rules(rules_file)
    result = parse_auth_log(log, year)
    alerts = detect(result.events, rules)
    lines = [
        f"Arquivo: {log}",
        f"Linhas: {result.total_lines} | tentativas de login: {len(result.events)} | "
        f"outras: {result.other_lines} | não reconhecidas: {result.unreadable_lines}",
        "",
    ]
    if not result.events:
        lines.append("Nenhuma tentativa de login reconhecida. Isto é mesmo um auth.log?")
        return "\n".join(lines)
    lines.append(f"Alertas: {len(alerts)}")
    for number, alert in enumerate(alerts, 1):
        lines += ["", format_alert(number, alert)]
    lines += ["", "Um alerta é um indício para investigar, não a prova de um ataque."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bolivar", description="Triagem defensiva de logs.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("analyze", help="procura comportamento suspeito em um auth.log")
    command.add_argument("log", type=Path, help="caminho do auth.log")
    command.add_argument("--rules", type=Path, default=Path("config/rules.yaml"),
                         help="arquivo de regras (padrão: config/rules.yaml)")
    command.add_argument("--year", type=int, choices=range(1970, 10000), metavar="ANO",
                         help="ano da primeira linha, se o log não informar (padrão: ano atual)")
    args = parser.parse_args(argv)

    # Um caractere que o terminal não conhece não pode derrubar o programa.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        print(analyze(args.log, args.rules, args.year))
    except (ConfigError, IngestionError) as error:
        print(f"Erro: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
