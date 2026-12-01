import hashlib
from pathlib import Path

import pytest

from bolivar.evaluation.metrics import Score, load_set, percent, score
from bolivar.ingestion import parse_auth_log

ROOT = Path(__file__).resolve().parent.parent
TEST_SET = ROOT / "data" / "eval" / "teste"


def test_the_final_test_set_was_not_changed() -> None:
    for line in (TEST_SET / "SHA256").read_text(encoding="utf-8").split("\n"):
        if line:
            expected, name = line.split()
            content = (TEST_SET / name.lstrip("*")).read_bytes()
            assert hashlib.sha256(content).hexdigest() == expected, name


@pytest.mark.parametrize("name", ["calibracao", "teste"])
def test_every_ip_has_a_label(name: str) -> None:
    events, labels = load_set(ROOT / "data" / "eval" / name)
    assert {event.ip for event in events} == set(labels)


def test_sets_do_not_share_ips() -> None:
    _, calibration = load_set(ROOT / "data" / "eval" / "calibracao")
    _, final = load_set(TEST_SET)
    assert not set(calibration) & set(final)


def test_score_counts_each_ip_once() -> None:
    labels = {ip: {"rotulo": label} for ip, label in
              (("a", "forca_bruta"), ("b", "comprometimento"), ("c", "legitimo"),
               ("d", "legitimo"))}
    found = {"brute_force_ssh": {"a", "c"}, "success_after_failures": {"a"}}
    assert score(labels, found, "qualquer_alerta") == Score(1, 1, 1, 1)
    # Alertar "comprometimento" em quem não entrou conta como falso positivo.
    assert score(labels, found, "success_after_failures") == Score(0, 1, 1, 2)


def test_percentages_never_favour_the_detector() -> None:
    assert percent(2, 3) == "2/3 = 66.6%"
    assert percent(1, 6, up=True) == "1/6 = 16.7%"
    assert percent(3, 26, up=True) == "3/26 = 11.6%"
    assert percent(0, 0) == "sem casos"


def test_expected_debian_format_is_accepted() -> None:
    result = parse_auth_log(Path(__file__).parent / "data" / "auth_bookworm_esperado.log")
    assert result.unreadable_lines == 0
    assert [(e.ip, e.user, e.success) for e in result.events] == [
        ("172.30.50.10", "admin", False),
        ("172.30.50.10", "root", False),
        ("172.30.50.11", "deploy", True),
    ]
