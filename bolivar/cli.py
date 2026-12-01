"""Linha de comando: bolivar analyze caminho/do/log --rules config/rules.yaml"""

import argparse
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from bolivar.analysis import AiSettings, Anonymizer, Outcome, analyze_alerts, prepare
from bolivar.analysis.prompt import Prompt
from bolivar.detection import Alert, ConfigError, detect, load_rules, related_alerts
from bolivar.audit import AuditLog
from bolivar.ingestion import IngestionError, ParseResult, parse_auth_log
from bolivar.permissions import Decision, authorize, propose
from bolivar.providers import BaseProvider, MockProvider, ProviderError
from bolivar.providers.groq import URL, GroqProvider
from bolivar.reports.markdown import build_report
from bolivar.reports.terminal import (format_alert, format_outcome, format_payload,
                                      format_proposals, safe)
from bolivar.settings import load_ai_settings, load_env


def say(text: str) -> None:
    """Avisos e perguntas vão para a saída de erro, para não sujar o relatório."""
    print(text, file=sys.stderr, flush=True)


def ask_to_send() -> str:
    print("Enviar? (s/N): ", end="", file=sys.stderr, flush=True)
    return input()


def create_provider(name: str, settings: AiSettings) -> BaseProvider:
    if name == "mock":
        return MockProvider()
    load_env(Path(".env"))
    return GroqProvider(settings.model, settings.timeout_seconds, settings.reasoning_effort)


def approve_sending(prompts: dict[int, Prompt], settings: AiSettings,
                    assume_yes: bool) -> Decision:
    """Mostra o que vai sair do computador e pede a confirmação."""
    say(format_payload(prompts))
    say(f"\nDestino: {URL} (modelo {safe(settings.model)})")
    say(f"Alertas a enviar: {len(prompts)}, com até {settings.max_attempts} tentativa(s) cada.")
    if not settings.anonymize:
        say("ATENÇÃO: anonimização DESLIGADA. IPs e usuários reais serão enviados.")
    return authorize("enviar_ia", ask_to_send, assume_yes)


def explain(alerts: list[Alert], name: str, settings: AiSettings, anonymizer: Anonymizer,
            audit: AuditLog, assume_yes: bool) -> list[Outcome]:
    """Pede as explicações, com confirmação quando os dados saem do computador."""
    def without(reason: str) -> list[Outcome]:
        return [Outcome(error=reason)] * len(alerts)

    action = "enviar_ia" if name == "groq" else "analise_simulada"
    try:
        provider = create_provider(name, settings)  # sem chave, nem adianta perguntar
    except (ProviderError, OSError, UnicodeDecodeError) as error:
        audit.record(action, Decision.NAO_SOLICITADA, "provedor_indisponivel", tool=name)
        return without(str(error))

    prompts = prepare(alerts, settings, anonymizer)
    if not prompts:
        return analyze_alerts(alerts, provider, settings, prompts=prompts)
    if name == "groq":
        decision = approve_sending(prompts, settings, assume_yes)
    else:
        decision = authorize(action)
    # Sem registro da decisão, nada é enviado.
    recorded = audit.record(action, decision, "ok" if decision.allows else "nao_enviado",
                            tool=name, count=len(prompts))
    if not decision.allows:
        return without("envio recusado: nada saiu do computador")
    if not recorded:
        return without("não enviado: não consegui gravar o log de auditoria")

    outcomes = analyze_alerts(alerts, provider, settings, prompts=prompts)
    for index in prompts:
        audit.record(action, decision, outcomes[index].code, tool=name,
                     target=anonymizer.marker("ip", alerts[index].ip),
                     count=outcomes[index].attempts)
    return outcomes


def read(log: Path, rules_file: Path, year: int | None,
         audit: AuditLog) -> tuple[ParseResult, list[Alert]]:
    try:
        rules = load_rules(rules_file)
        result = parse_auth_log(log, year)
    except (ConfigError, IngestionError):
        audit.record("ler_log", Decision.PERMITIDO, "erro_de_entrada", tool="auth_log")
        raise
    audit.record("ler_log", Decision.PERMITIDO, "ok", tool="auth_log", count=len(result.events))
    return result, detect(result.events, rules)


@dataclass
class Run:
    """O que uma execução encontrou, para a tela e para o relatório."""

    summary: str
    alerts: list[Alert]
    outcomes: list[Outcome] = field(default_factory=list)


def analyze(log: Path, rules_file: Path, year: int | None, ai: str, settings: AiSettings,
            audit: AuditLog, assume_yes: bool = False) -> tuple[str, Run]:
    result, alerts = read(log, rules_file, year, audit)
    run = Run(f"Linhas: {result.total_lines} | tentativas de login: {len(result.events)} | "
              f"outras: {result.other_lines} | não reconhecidas: {result.unreadable_lines}", alerts)
    lines = [f"Arquivo: {log}", run.summary, ""]
    if not result.events:
        lines.append("Nenhuma tentativa de login reconhecida. Isto é mesmo um auth.log?")
        return "\n".join(lines), run
    lines.append(f"Alertas: {len(alerts)}")

    # Os apelidos são dados na ordem dos alertas e valem para esta execução.
    anonymizer = Anonymizer()
    markers = [anonymizer.marker("ip", alert.ip) for alert in alerts]
    for alert, marker in zip(alerts, markers):
        audit.record("detectar", Decision.PERMITIDO, "ok", tool=alert.rule, target=marker)

    outcomes: list[Outcome] = []
    if ai != "none" and alerts:
        outcomes = run.outcomes = explain(alerts, ai, settings, anonymizer, audit, assume_yes)

    for number, alert in enumerate(alerts, 1):
        lines += ["", format_alert(number, alert, markers[number - 1],
                                  related_alerts(alerts, number - 1))]
        if outcomes:
            lines.append(format_outcome(outcomes[number - 1]))
        proposals = propose(alert)
        for proposal in proposals:
            audit.record(proposal.action, Decision.PROPOSTO, "nao_executado", tool=alert.rule,
                         target=anonymizer.marker(proposal.target_kind, proposal.target))
        lines.append(format_proposals(proposals))
    lines += ["", "Um alerta é um indício para investigar, não a prova de um ataque."]
    return "\n".join(lines), run


def write_report(path: Path, log: Path, run: Run, audit: AuditLog) -> bool:
    """Grava o relatório. Nunca sobrescreve: o caminho poderia ser o próprio log."""
    content = build_report(log.name, run.summary, run.alerts, run.outcomes, datetime.now())
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError:
        say(f"Erro: {path} já existe. Escolha outro nome; nada foi sobrescrito.")
    except OSError as error:
        say(f"Erro: não consegui gravar o relatório: {error}")
    else:
        audit.record("gerar_relatorio", Decision.PERMITIDO, "ok", tool="relatorio",
                     count=len(run.alerts))
        say(f"Relatório gravado em {path}")
        return True
    audit.record("gerar_relatorio", Decision.PERMITIDO, "erro_de_entrada", tool="relatorio")
    return False


def preview(log: Path, rules_file: Path, year: int | None, settings: AiSettings,
            audit: AuditLog) -> str:
    """Mostra o que seria enviado, sem enviar nada."""
    _, alerts = read(log, rules_file, year, audit)
    anonymizer = Anonymizer()
    for alert in alerts:
        anonymizer.marker("ip", alert.ip)
    prompts = prepare(alerts, settings, anonymizer)
    if not prompts:
        return "Nada seria enviado: não há alertas ou eles passam dos limites."
    return "NADA FOI ENVIADO. Isto é o que iria para a IA.\n\n" + format_payload(prompts)


def build_parser() -> argparse.ArgumentParser:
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
    command.add_argument("--yes", action="store_true",
                         help="confirma o envio à IA sem perguntar (uso não interativo)")
    command.add_argument("--report", type=Path, metavar="ARQUIVO.md",
                         help="grava um relatório em Markdown (não sobrescreve)")
    command.add_argument("--audit-log", type=Path, default=Path("logs/audit.jsonl"),
                         help="log de auditoria (padrão: logs/audit.jsonl)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Um caractere que o terminal não conhece não pode derrubar o programa.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    audit = AuditLog(args.audit_log)
    try:
        # Sem IA, um erro na configuração da IA não pode impedir a detecção.
        wants_ai = args.ai != "none" or args.show_prompt
        settings = load_ai_settings(args.settings) if wants_ai else AiSettings()
        if args.no_anonymize:
            settings = settings.model_copy(update={"anonymize": False})
        if args.show_prompt:
            print(preview(args.log, args.rules, args.year, settings, audit))
        else:
            screen, run = analyze(args.log, args.rules, args.year, args.ai, settings, audit,
                                  args.yes)
            print(screen)
            if args.report and not write_report(args.report, args.log, run, audit):
                return 2
    except (ConfigError, IngestionError) as error:
        print(f"Erro: {error}", file=sys.stderr)
        return 2
    finally:
        if audit.failed:
            say(f"Aviso: não consegui gravar o log de auditoria em {audit.path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
