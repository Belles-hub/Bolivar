from pathlib import Path

import pytest

from bolivar.cli import main
from bolivar.analysis import Analysis, Outcome
from bolivar.reports.terminal import format_outcome, safe

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = str(ROOT / "data" / "samples" / "auth_sample.log")
RULES = str(ROOT / "config" / "rules.yaml")


@pytest.fixture(autouse=True)
def audit_in_a_temporary_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Os testes não escrevem no logs/ do projeto nem leem o .env de verdade."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)


def test_analyze_the_sample(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", SAMPLE, "--rules", RULES, "--year", "2026"]) == 0
    output = capsys.readouterr().out
    assert "Alertas: 3" in output
    assert "Login bem-sucedido após várias falhas" in output
    assert "IP: 203.0.113.45" in output


BASE = ["analyze", SAMPLE, "--rules", RULES, "--year", "2026",
        "--settings", str(ROOT / "config" / "settings.yaml")]


def test_mock_explains_and_restores_the_real_values(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*BASE, "--ai", "mock"]) == 0
    output = capsys.readouterr().out
    assert output.count("MITRE ATT&CK: T1") == 3
    assert "vindas de 203.0.113.45" in output  # o apelido ip_1 foi trocado de volta


def test_without_key_the_alerts_still_appear(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*BASE, "--ai", "groq"]) == 0
    output = capsys.readouterr().out
    assert "Alertas: 3" in output
    assert output.count("Sem explicação da IA: falta a variável") == 3


def test_show_prompt_sends_nothing_and_hides_values(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*BASE, "--ai", "groq", "--show-prompt"]) == 0
    output = capsys.readouterr().out
    assert "NADA FOI ENVIADO" in output and "usuario_1" in output
    assert "203.0.113.45" not in output and "deploy" not in output


def test_invalid_settings_are_an_error(tmp_path: Path) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text("ai: {anonimizar: false}", encoding="utf-8")
    base = ["analyze", SAMPLE, "--rules", RULES, "--settings", str(path)]
    assert main([*base, "--ai", "mock"]) == 2
    assert main(base) == 0  # sem IA, a detecção continua funcionando


def test_preview_respects_the_limits(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text("ai: {max_alerts: 1}", encoding="utf-8")
    main(["analyze", SAMPLE, "--rules", RULES, "--settings", str(path), "--show-prompt"])
    output = capsys.readouterr().out
    assert "Mensagem do alerta 3 " in output and "Mensagem do alerta 1 " not in output


def test_missing_file_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", "nao_existe.log", "--rules", RULES]) == 2
    assert "Erro:" in capsys.readouterr().err


def test_control_characters_cannot_change_the_terminal() -> None:
    assert safe("a\x1b[2Jb\rc") == "a\\x1b[2Jb\\rc"
    assert len(safe("a" * 1000)) < 250


def test_special_spaces_from_the_ai_are_readable_but_controls_are_not_run() -> None:
    analysis = Analysis(
        observacao="em 10\u202fs\x1b[2J", evidencias=[1], interpretacao="a", limitacoes="a",
        confianca=0.5, prioridade="alto", tecnica_mitre="T1078",
        recomendacao_defensiva="a", proximo_passo="a")
    shown = format_outcome(Outcome(analysis=analysis))
    assert "em 10 s\\x1b[2J" in shown
    assert safe("a\u202fb") == "a\\u202fb"  # fora do texto da IA nada muda
