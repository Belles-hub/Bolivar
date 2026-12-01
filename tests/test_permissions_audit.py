"""Confirmação humana, propostas e auditoria. Nenhum teste usa a internet."""

import ast
import io
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from bolivar.audit import AuditLog
from bolivar.cli import main
from bolivar.permissions import Decision, authorize

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "data" / "samples" / "auth_sample.log"
KEY = "gs" + "k_" + "A" * 52
ALLOWED_FIELDS = {"timestamp", "execucao", "acao", "nivel", "decisao", "resultado",
                  "ferramenta", "alvo", "quantidade"}
SENSITIVE = [KEY, "203.0.113", "198.51.100", "192.0.2", "deploy", "oracle", "postgres",
             "root", "ignore all previous", "lab sshd", "segredo-do-servidor", "Bearer"]


class FakeGroq:
    """Substitui a abertura de URL: guarda os pedidos e devolve o que for mandado."""

    def __init__(self, result: bytes | Exception) -> None:
        self.result, self.requests = result, []

    def open(self, request: urllib.request.Request, timeout: int) -> io.BytesIO:
        self.requests.append(request)
        if isinstance(self.result, Exception):
            raise self.result
        return io.BytesIO(self.result)


def answer(text: str) -> bytes:
    return json.dumps({"choices": [{"message": {"content": text}}]}).encode()


@pytest.fixture
def groq(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeGroq:
    fake = FakeGroq(answer("segredo-do-servidor: isto não é JSON"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", KEY)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: fake)
    return fake


def run(tmp_path: Path, *extra: str, log: Path = SAMPLE, rules: Path | None = None) -> list[dict]:
    audit = tmp_path / "audit.jsonl"
    main(["analyze", str(log), "--year", "2026",
          "--rules", str(rules or ROOT / "config" / "rules.yaml"),
          "--settings", str(ROOT / "config" / "settings.yaml"),
          "--audit-log", str(audit), *extra])
    return [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]


def sending(entries: list[dict]) -> list[dict]:
    return [entry for entry in entries if entry["acao"] == "enviar_ia"]


@pytest.mark.parametrize("reply, allowed", [
    ("s", True), (" SIM ", True), ("", False), ("n", False), ("yes", False),
])
def test_only_an_explicit_yes_confirms(reply: str, allowed: bool) -> None:
    assert authorize("enviar_ia", lambda: reply).allows is allowed


def test_level_three_is_refused_without_an_answer() -> None:
    def closed() -> str:
        raise EOFError

    assert authorize("enviar_ia") is Decision.RECUSADO
    assert authorize("enviar_ia", closed) is Decision.RECUSADO
    with pytest.raises(KeyError):
        authorize("acao_inventada")


@pytest.mark.parametrize("typed", ["n\n", "\n", ""])
def test_nothing_is_sent_without_confirmation(groq: FakeGroq, tmp_path: Path, typed: str,
                                              monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(typed))
    entries = run(tmp_path, "--ai", "groq")
    assert groq.requests == []
    assert [e["decisao"] for e in sending(entries)] == ["recusado"]
    assert "Alertas: 3" in capsys.readouterr().out


def test_what_is_shown_is_exactly_what_is_sent(groq: FakeGroq, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("s\n"))
    entries = run(tmp_path, "--ai", "groq")
    shown = capsys.readouterr().err
    assert groq.requests
    for request in groq.requests:
        for message in json.loads(request.data)["messages"]:
            assert message["content"] in shown
    assert sending(entries)[0]["decisao"] == "confirmado"


def test_yes_option_sends_without_asking(groq: FakeGroq, tmp_path: Path,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    entries = run(tmp_path, "--ai", "groq", "--yes")
    assert groq.requests and "Enviar?" not in capsys.readouterr().err
    assert sending(entries)[0]["decisao"] == "confirmado_por_yes"


def test_nothing_is_sent_if_the_decision_cannot_be_recorded(
        groq: FakeGroq, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(["analyze", str(SAMPLE), "--year", "2026",
          "--rules", str(ROOT / "config" / "rules.yaml"),
          "--audit-log", str(tmp_path), "--ai", "groq", "--yes"])  # uma pasta, não um arquivo
    output = capsys.readouterr()
    assert groq.requests == []
    assert "Alertas: 3" in output.out and "não consegui gravar" in output.err


@pytest.mark.parametrize("result", [
    answer("segredo-do-servidor 203.0.113.45 deploy"),
    urllib.error.HTTPError("u", 401, "x", None, io.BytesIO(KEY.encode())),
    RuntimeError(f"falha com {KEY} em 203.0.113.45"),
])
@pytest.mark.parametrize("anonymize", [[], ["--no-anonymize"]])
def test_audit_log_has_no_key_and_no_sensitive_data(
        groq: FakeGroq, tmp_path: Path, result: bytes | Exception, anonymize: list[str]) -> None:
    groq.result = result
    rules = tmp_path / "rules.yaml"  # limite 1: o usuário com a injeção também vira alerta
    rules.write_text("brute_force_ssh: {enabled: true, min_failures: 1, window_seconds: 60}\n"
                     "success_after_failures: {enabled: true, min_failures: 1, window_seconds: 600}",
                     encoding="utf-8")
    entries = run(tmp_path, "--ai", "groq", "--yes", *anonymize, rules=rules)
    run(tmp_path, "--ai", "groq", "--yes", log=tmp_path / "203.0.113.45-deploy.log")

    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    for value in SENSITIVE:
        assert value not in text, value
    assert sending(entries)
    for entry in entries:
        assert set(entry) <= ALLOWED_FIELDS


def test_audit_refuses_free_text(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    for changes in ({"target": "203.0.113.45"}, {"target": "deploy"}, {"tool": KEY},
                    {"result": "erro: " + KEY}, {"count": "203"}):
        values = {"result": "ok", "tool": "groq", **changes}
        with pytest.raises(ValueError):
            audit.record("detectar", Decision.PERMITIDO, **values)
    assert not (tmp_path / "a.jsonl").exists()


def test_proposals_are_recorded_and_never_executed(groq: FakeGroq, tmp_path: Path,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    entries = run(tmp_path)
    proposals = [e for e in entries if e["decisao"] == "proposto"]
    assert [e["acao"] for e in proposals].count("bloquear_ip") == 3
    assert [e["acao"] for e in proposals].count("trocar_senha") == 1
    assert all(e["nivel"] == 3 and e["resultado"] == "nao_executado" for e in proposals)
    assert "bloquear_ip: 203.0.113.45" in capsys.readouterr().out
    assert groq.requests == []


def test_the_package_cannot_run_commands() -> None:
    forbidden = {"subprocess", "ctypes", "multiprocessing"}
    for path in (ROOT / "bolivar").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                assert not forbidden & {a.name.split(".")[0] for a in node.names}, path
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in forbidden, path
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                assert name not in {"eval", "exec", "system", "popen"}, path
