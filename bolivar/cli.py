"""Linha de comando: bolivar analyze caminho/do/log --rules config/rules.yaml"""

import argparse
import re
import sys
from pathlib import Path

from bolivar.analysis import TECHNIQUES, AiSettings, Outcome, analyze_alerts
from bolivar.analysis.analyzer import fits, sending_order
from bolivar.analysis.prompt import build_prompt
from bolivar.detection import Alert, ConfigError, detect, load_rules
from bolivar.ingestion import IngestionError, parse_auth_log
from bolivar.providers import BaseProvider, MockProvider, ProviderError
from bolivar.providers.groq import GroqProvider
from bolivar.settings import load_ai_settings, load_env

MAX_EVIDENCE = 6
MAX_USERS = 5
MAX_TEXT = 200
MAX_AI_TEXT = 700
ALIAS = re.compile(r"\b(?:ip|usuario)_\d+\b")


def safe(text: str, limit: int = MAX_TEXT) -> str:
    """Prepara texto vindo do log ou da IA para a tela.

    Caracteres de controle poderiam apagar linhas ou mudar cores no terminal,
    escondendo um alerta. Aqui eles viram texto visível.
    """
    clean = "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)
    return clean if len(clean) <= limit else clean[:limit] + "..."


def format_alert(number: int, alert: Alert) -> str:
    events = list(dict.fromkeys(alert.events))  # linhas repetidas aparecem uma vez
    first, last = alert.events[0].timestamp, alert.events[-1].timestamp
    users = ", ".join(safe(user) for user in alert.users[:MAX_USERS])
    if len(alert.users) > MAX_USERS:
        users += f" e mais {len(alert.users) - MAX_USERS}"
    lines = [
        f"[{number}] {alert.title}",
        f"    Prioridade (pela regra): {alert.base_priority}",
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


def format_outcome(outcome: Outcome) -> str:
    analysis = outcome.analysis
    if analysis is None:
        return f"    Sem explicação da IA: {safe(outcome.error or 'motivo desconhecido')}"

    def show(text: str) -> str:
        # Os apelidos voltam a ser os valores reais só aqui, no seu computador.
        text = ALIAS.sub(lambda m: outcome.aliases.get(m[0], m[0]), text)
        return safe(text, MAX_AI_TEXT)

    code = analysis.tecnica_mitre
    return "\n".join([
        "    Explicação da IA (pode errar; confira nas evidências):",
        f"      Observação: {show(analysis.observacao)}",
        f"      Interpretação: {show(analysis.interpretacao)}",
        f"      Limitações: {show(analysis.limitacoes)}",
        f"      Linhas citadas: {', '.join(map(str, analysis.evidencias))}",
        f"      MITRE ATT&CK: {code} {TECHNIQUES[code]}",
        f"      Prioridade sugerida: {analysis.prioridade} | confiança: {analysis.confianca:.0%}",
        f"      Proposta (nada é executado): {show(analysis.recomendacao_defensiva)}",
        f"      Próximo passo: {show(analysis.proximo_passo)}",
    ])


def create_provider(name: str, settings: AiSettings) -> BaseProvider:
    if name == "mock":
        return MockProvider()
    load_env(Path(".env"))
    return GroqProvider(settings.model, settings.timeout_seconds, settings.reasoning_effort)


def explain(alerts: list[Alert], name: str, settings: AiSettings) -> list[Outcome]:
    try:
        provider = create_provider(name, settings)
    except (ProviderError, OSError, UnicodeDecodeError) as error:
        return [Outcome(error=str(error))] * len(alerts)
    return analyze_alerts(alerts, provider, settings)


def preview(alerts: list[Alert], settings: AiSettings) -> str:
    """Mostra exatamente o que seria enviado, sem enviar nada."""
    if not alerts:
        return "Sem alertas: nada seria enviado."
    chosen = [(index, build_prompt(alerts[index], settings))
              for index in sending_order(alerts, settings)]
    chosen = [(index, prompt) for index, prompt in chosen if fits(prompt, settings)]
    if not chosen:
        return "Nada seria enviado: os alertas passam do limite max_input_chars."
    parts = ["NADA FOI ENVIADO. Isto é o que iria para a IA.",
             "", "Instruções (iguais para todos):", chosen[0][1].system]
    for index, prompt in chosen:
        parts += ["", f"Dados do alerta {index + 1}:", safe(prompt.user.split("\n")[2], 20_000)]
    return "\n".join(parts)


def analyze(log: Path, rules_file: Path, year: int | None, ai: str = "none",
            settings: AiSettings | None = None) -> str:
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
    outcomes: list[Outcome] = []
    if ai != "none" and alerts:
        settings = settings or AiSettings()
        if ai == "groq":
            hidden = "com" if settings.anonymize else "SEM"
            print(f"Enviando dados dos alertas ao Groq, {hidden} anonimização...", file=sys.stderr)
        outcomes = explain(alerts, ai, settings)
    for number, alert in enumerate(alerts, 1):
        lines += ["", format_alert(number, alert)]
        if outcomes:
            lines.append(format_outcome(outcomes[number - 1]))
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
    command.add_argument("--ai", choices=("none", "mock", "groq"), default="none",
                         help="quem explica os alertas (padrão: ninguém, nada sai do computador)")
    command.add_argument("--settings", type=Path, default=Path("config/settings.yaml"),
                         help="configuração da IA (padrão: config/settings.yaml)")
    command.add_argument("--no-anonymize", action="store_true",
                         help="envia IPs e usuários reais à IA")
    command.add_argument("--show-prompt", action="store_true",
                         help="mostra o que seria enviado à IA e não envia")
    args = parser.parse_args(argv)

    # Um caractere que o terminal não conhece não pode derrubar o programa.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        # Sem IA, um erro na configuração da IA não pode impedir a detecção.
        wants_ai = args.ai != "none" or args.show_prompt
        settings = load_ai_settings(args.settings) if wants_ai else AiSettings()
        if args.no_anonymize:
            settings = settings.model_copy(update={"anonymize": False})
        if args.show_prompt:
            result = parse_auth_log(args.log, args.year)
            print(preview(detect(result.events, load_rules(args.rules)), settings))
        else:
            print(analyze(args.log, args.rules, args.year, args.ai, settings))
    except (ConfigError, IngestionError) as error:
        print(f"Erro: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
