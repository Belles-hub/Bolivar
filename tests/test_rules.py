from datetime import datetime, timedelta
from pathlib import Path

import pytest

from bolivar.detection import ConfigError, Rule, detect, load_rules
from bolivar.ingestion import AuthEvent, parse_auth_log

ROOT = Path(__file__).resolve().parent.parent
# Limites fixos para testar a lógica; os do rules.yaml mudam com a calibração.
RULES = {"brute_force_ssh": Rule(True, 5, 60), "success_after_failures": Rule(True, 5, 600)}
CONFIGURED = load_rules(ROOT / "config" / "rules.yaml")
START = datetime(2026, 11, 28, 10, 0, 0)


def events(*seconds: int, success_at: int | None = None, ip: str = "192.0.2.1") -> list[AuthEvent]:
    """Falhas nos segundos dados e, se pedido, um sucesso."""
    items = [(s, False) for s in seconds]
    if success_at is not None:
        items.append((success_at, True))
    return [AuthEvent(START + timedelta(seconds=s), ok, "root", ip, False, n, "linha")
            for n, (s, ok) in enumerate(sorted(items), 1)]


def names(found: list) -> list[str]:
    return [alert.rule for alert in found]


def test_sample_gives_exactly_the_expected_alerts() -> None:
    events = parse_auth_log(ROOT / "data" / "samples" / "auth_sample.log", 2026).events
    found = detect(events, CONFIGURED)
    assert [(alert.rule, alert.ip, alert.failures) for alert in found] == [
        ("brute_force_ssh", "198.51.100.23", 8),
        ("brute_force_ssh", "203.0.113.45", 6),
        ("success_after_failures", "203.0.113.45", 6),
    ]


@pytest.mark.parametrize("seconds, expected", [
    ((0, 1, 2, 3), 0),             # abaixo do limite
    ((0, 15, 30, 45, 60), 1),      # exatamente no limite da janela
    ((0, 20, 40, 50, 61), 0),      # 5 falhas, mas em mais de 60 s
    (tuple(range(0, 300, 10)), 1), # ataque contínuo: um alerta só
    ((0, 1, 2, 3, 4, 500, 501, 502, 503, 504), 2),  # dois ataques separados
])
def test_brute_force_window(seconds: tuple[int, ...], expected: int) -> None:
    found = detect(events(*seconds), RULES)
    assert len(found) == expected


def test_different_ips_do_not_add_up() -> None:
    mixed = events(0, 1, 2) + events(3, 4, 5, ip="192.0.2.2")
    assert detect(mixed, RULES) == []


def test_success_after_failures() -> None:
    assert "success_after_failures" in names(detect(events(0, 1, 2, 3, 4, success_at=5), RULES))
    assert "success_after_failures" not in names(detect(events(0, 1, 2, 3, success_at=5), RULES))
    # Falhas antigas demais não contam.
    assert "success_after_failures" not in names(detect(events(0, 1, 2, 3, 4, success_at=900), RULES))
    # Sucesso antes das falhas não é este alerta.
    assert "success_after_failures" not in names(detect(events(1, 2, 3, 4, 5, success_at=0), RULES))


def test_second_success_does_not_repeat_the_alert() -> None:
    items = events(0, 1, 2, 3, 4, success_at=5) + events(success_at=6)
    assert names(detect(items, RULES)).count("success_after_failures") == 1


def test_disabled_rule_finds_nothing() -> None:
    off = {name: Rule(False, 1, 1) for name in RULES}
    assert detect(events(0, 1, 2, 3, 4, success_at=5), off) == []


@pytest.mark.parametrize("text", [
    "",
    "brute_force_ssh: {}",
    "brute_forse_ssh: {enabled: true, min_failures: 5, window_seconds: 60}",
    "brute_force_ssh: {enabled: true, min_failures: 0, window_seconds: 60}\n"
    "success_after_failures: {enabled: true, min_failures: 5, window_seconds: 600}",
    "brute_force_ssh: {enabled: sim, min_failures: 5, window_seconds: 60}\n"
    "success_after_failures: {enabled: true, min_failures: 5, window_seconds: 600}",
    "!!python/object/apply:os.system ['echo perigo']",
])
def test_invalid_rules_are_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_rules(path)
