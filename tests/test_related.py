"""Contexto entre alertas, resumo das linhas enviadas e confiança declarada."""

from pathlib import Path

from bolivar.analysis import AiSettings, analyze_alerts, prepare
from bolivar.detection import detect, load_rules, related_alerts
from bolivar.ingestion import parse_auth_log
from bolivar.providers import MockProvider
from bolivar.providers.mock import read_data
from bolivar.reports.terminal import format_alert, format_outcome

ROOT = Path(__file__).resolve().parent.parent
ALERTS = detect(parse_auth_log(ROOT / "data/samples/auth_sample.log", 2026).events,
                load_rules(ROOT / "config/rules.yaml"))


def sent(settings: AiSettings = AiSettings()) -> list[dict]:
    prompts = prepare(ALERTS, settings)
    return [read_data(prompts[i].user) for i in range(len(ALERTS))]


def test_the_rules_link_alerts_of_the_same_ip() -> None:
    assert related_alerts(ALERTS, 0) == []
    assert [(r.number, r.successful_login) for r in related_alerts(ALERTS, 1)] == [(3, True)]
    assert [(r.number, r.successful_login) for r in related_alerts(ALERTS, 2)] == [(2, False)]


def test_the_note_goes_to_the_prompt_with_the_alias_only() -> None:
    data = sent()[1]
    assert data["alertas_relacionados"] == [
        f"o mesmo {data['ip']} teve login bem-sucedido no alerta 3"]
    prompt = prepare(ALERTS, AiSettings())[1].user
    for value in ("203.0.113.45", "deploy"):
        assert value not in prompt
    assert sent()[0]["alertas_relacionados"] == []


def test_prompt_says_totals_and_how_many_lines_are_examples() -> None:
    assert sent()[0]["linhas_mostradas"] == (
        "8 falhas no total; mostradas 6 linhas de falha e 0 de sucesso")
    assert len(sent()[0]["eventos"]) == 6


def test_prompt_counts_the_success_line_apart_and_gives_the_duration() -> None:
    for data, alert in zip(sent(), ALERTS):
        shown = data["eventos"]
        successes = sum(e["resultado"] == "sucesso" for e in shown)
        assert data["linhas_mostradas"] == (
            f"{alert.failures} falhas no total; mostradas "
            f"{len(shown) - successes} linhas de falha e {successes} de sucesso")
        assert data["duracao_segundos"] == round(
            (alert.events[-1].timestamp - alert.events[0].timestamp).total_seconds())
    assert any(e["resultado"] == "sucesso" for e in sent()[2]["eventos"])


def test_screen_shows_the_note_and_the_uncalibrated_confidence() -> None:
    assert "Relacionado (pela regra): o mesmo IP teve login bem-sucedido no alerta 3" in (
        format_alert(2, ALERTS[1], "ip_2", related_alerts(ALERTS, 1)))
    outcome = analyze_alerts(ALERTS, MockProvider(), AiSettings())[0]
    assert "Confiança declarada pela IA (não calibrada): 0%" in format_outcome(outcome)


def test_context_does_not_change_detection() -> None:
    before = [(a.rule, a.ip, a.failures, a.base_priority) for a in ALERTS]
    prepare(ALERTS, AiSettings())
    assert before == [(a.rule, a.ip, a.failures, a.base_priority) for a in ALERTS]
