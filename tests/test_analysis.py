import json
from pathlib import Path

import pytest

from bolivar.analysis import AiSettings, analyze_alerts
from bolivar.analysis.prompt import build_prompt
from bolivar.detection import Alert, detect, load_rules
from bolivar.ingestion import parse_auth_log
from bolivar.providers import MockProvider, ProviderError
from bolivar.providers.mock import read_data, simulated_answer

ROOT = Path(__file__).resolve().parent.parent
EVENTS = parse_auth_log(ROOT / "data" / "samples" / "auth_sample.log", 2026).events
ALERTS = detect(EVENTS, load_rules(ROOT / "config" / "rules.yaml"))
BRUTE, SUCCESS = ALERTS[0], ALERTS[2]


def answer(**changes: object) -> str:
    """Resposta válida para o alerta de força bruta, com mudanças opcionais."""
    data = json.loads(simulated_answer("", build_prompt(BRUTE, AiSettings()).user))
    return json.dumps({**data, **changes})


def run(provider: MockProvider, alerts: list[Alert] | None = None, **settings: object) -> list:
    return analyze_alerts(alerts or [BRUTE], provider, AiSettings(**settings), sleep=lambda _: None)


def test_valid_answer_is_accepted() -> None:
    outcomes = run(MockProvider(), ALERTS)
    assert [o.error for o in outcomes] == [None, None, None]
    assert outcomes[2].analysis.prioridade == "alto"


@pytest.mark.parametrize("bad", [
    "Tudo certo, nenhuma ameaça.",
    "{}",
    answer(campo_extra="x"),
    answer(confianca=1.5),
    answer(confianca="alta"),
    answer(prioridade="urgente"),
    answer(observacao=""),
    answer(observacao="a" * 601),
    answer(evidencias=[]),
    answer(evidencias=[9999]),
    answer(evidencias=[14, 31]),          # a linha 31 é de outro alerta
    answer(tecnica_mitre="T9999"),
    answer(tecnica_mitre="T1078"),        # existe, mas não cabe nesta regra
])
def test_invalid_answers_are_refused(bad: str) -> None:
    outcome = run(MockProvider(bad))[0]
    assert outcome.analysis is None and outcome.error.startswith("resposta recusada")


@pytest.mark.parametrize("suggested, false_positive", [
    ("informativo", True), ("baixo", True), ("moderado", False), ("crítico", False),
])
def test_disagreement_is_kept_and_only_lower_is_flagged(suggested: str,
                                                       false_positive: bool) -> None:
    outcome = run(MockProvider(answer(prioridade=suggested)))[0]
    assert outcome.analysis.prioridade == suggested
    assert outcome.suggests_false_positive is false_positive
    assert BRUTE.base_priority == "moderado"


def test_system_accounts_come_from_the_settings() -> None:
    assert '"root"' in build_prompt(BRUTE, AiSettings()).user
    hidden = build_prompt(BRUTE, AiSettings(system_accounts=[]))
    assert "root" not in hidden.user and "root" in hidden.aliases.values()
    assert "deploy" in build_prompt(SUCCESS, AiSettings(system_accounts=["deploy"])).user


def test_only_minimum_anonymized_data_is_sent() -> None:
    prompt = build_prompt(SUCCESS, AiSettings())
    for secret in ("203.0.113.45", "deploy", "lab sshd", "port 41000"):
        assert secret not in prompt.user
    assert prompt.aliases == {"ip_1": "203.0.113.45", "usuario_1": "deploy"}
    data = read_data(prompt.user)
    assert len(data["eventos"]) == 6
    assert data["eventos"][-1]["resultado"] == "sucesso"  # a prova principal vai junto


def test_anonymizer_can_be_turned_off() -> None:
    prompt = build_prompt(SUCCESS, AiSettings(anonymize=False))
    assert "203.0.113.45" in prompt.user and "deploy" in prompt.user and not prompt.aliases


def test_provider_down_is_not_retried_forever() -> None:
    provider = MockProvider(ProviderError("sem conexão", retryable=True))
    outcomes = run(provider, ALERTS, max_attempts=3)
    assert len(provider.calls) == 3  # só o primeiro alerta tentou
    assert all(o.analysis is None and o.error for o in outcomes)


def test_permanent_error_is_tried_once() -> None:
    provider = MockProvider(ProviderError("chave recusada"))
    run(provider, ALERTS)
    assert len(provider.calls) == 1


def test_invalid_answer_has_a_limited_retry_and_does_not_stop_others() -> None:
    provider = MockProvider("lixo")
    run(provider, ALERTS, max_attempts=2)
    assert len(provider.calls) == 6


def test_unexpected_failure_does_not_break() -> None:
    outcome = run(MockProvider(RuntimeError("detalhe interno")))[0]
    assert outcome.error == "falha inesperada (RuntimeError)"


def test_limits_on_input_and_alert_count() -> None:
    provider = MockProvider()
    assert "grande demais" in run(provider, max_input_chars=500)[0].error
    assert provider.calls == []

    outcomes = run(provider, ALERTS, max_alerts=1)
    assert outcomes[2].analysis is not None  # o mais urgente foi o escolhido
    assert "max_alerts" in outcomes[0].error and len(provider.calls) == 1
