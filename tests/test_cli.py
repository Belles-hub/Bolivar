from pathlib import Path

import pytest

from bolivar.cli import main, safe

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = str(ROOT / "data" / "samples" / "auth_sample.log")
RULES = str(ROOT / "config" / "rules.yaml")


def test_analyze_the_sample(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", SAMPLE, "--rules", RULES, "--year", "2026"]) == 0
    output = capsys.readouterr().out
    assert "Alertas: 3" in output
    assert "Login bem-sucedido após várias falhas" in output
    assert "IP: 203.0.113.45" in output


def test_missing_file_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", "nao_existe.log", "--rules", RULES]) == 2
    assert "Erro:" in capsys.readouterr().err


def test_control_characters_cannot_change_the_terminal() -> None:
    assert safe("a\x1b[2Jb\rc") == "a\\x1b[2Jb\\rc"
    assert len(safe("a" * 1000)) < 250
