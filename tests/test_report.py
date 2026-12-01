import json
import re
from datetime import datetime
from pathlib import Path

import pytest

from bolivar.analysis import Analysis, Outcome
from bolivar.cli import main
from bolivar.detection import Alert
from bolivar.ingestion import AuthEvent
from bolivar.reports.markdown import build_report

ROOT = Path(__file__).resolve().parent.parent
BASE = ["analyze", str(ROOT / "data/samples/auth_sample.log"), "--year", "2026",
        "--rules", str(ROOT / "config/rules.yaml"),
        "--settings", str(ROOT / "config/settings.yaml")]
EVIL = "![x](http://mal.example/?v=1) <img src=x> [clique](www.mal.example) ``` # titulo | a@b.com"


@pytest.fixture(autouse=True)
def temporary_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def test_report_has_summary_evidence_and_priority_order(tmp_path: Path) -> None:
    assert main([*BASE, "--ai", "mock", "--report", "saida/r.md"]) == 0
    report = (tmp_path / "saida" / "r.md").read_text(encoding="utf-8")
    assert "- Alertas: 3" in report and "31: Nov 28 11:02:43" in report
    assert re.findall(r"^## Alerta (\d)", report, re.MULTILINE) == ["3", "1", "2"]
    assert "Confiança declarada pela IA (não calibrada)" in report
    assert "o mesmo IP teve login bem-sucedido no alerta 3" in report
    audit = [json.loads(line) for line in
             (tmp_path / "logs" / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert audit[-1]["acao"] == "gerar_relatorio" and audit[-1]["nivel"] == 2


def test_existing_files_are_never_overwritten(tmp_path: Path,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "auth.log"
    target.write_text("prova", encoding="utf-8")
    assert main([*BASE, "--report", str(target)]) == 2
    assert target.read_text(encoding="utf-8") == "prova"
    output = capsys.readouterr()
    assert "já existe" in output.err and "Alertas: 3" in output.out


def test_untrusted_text_cannot_create_links_images_or_close_the_block() -> None:
    event = AuthEvent(datetime(2026, 11, 28, 10), False, EVIL, "192.0.2.1", True, 7,
                      "linha ``` ![y](http://mal.example)")
    analysis = Analysis(
        observacao=EVIL, evidencias=[7], interpretacao=EVIL, limitacoes="a", confianca=0.5,
        prioridade="alto", tecnica_mitre="T1110", recomendacao_defensiva=EVIL, proximo_passo="a")
    alert = Alert("brute_force_ssh", "Força bruta no SSH", "192.0.2.1", (event,))
    report = build_report("x.log", "resumo", [alert], [Outcome(analysis=analysis)],
                          datetime(2026, 12, 1))

    # O bloco de evidências usa uma cerca maior que as crases do log e fecha direito.
    block = re.search(r"^(````+)text\n(.*?)\n\1$", report, re.MULTILINE | re.DOTALL)
    assert block and "![y]" in block[2]
    outside = report.replace(block[0], "")
    for dangerous in ("![", "](", "http://", "www.mal", "a@b", "\n# titulo"):
        assert dangerous not in outside, dangerous
    assert not re.search(r"(?<!\\)<img", outside)  # o "<" só aparece escapado, como texto
    assert "\\<img" in outside
