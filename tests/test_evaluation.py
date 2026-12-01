import hashlib
from collections import Counter
from pathlib import Path

import pytest

from bolivar.detection import detect, load_rules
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


def test_log_from_the_lab_container_is_accepted() -> None:
    """Log real do OpenSSH do laboratório (Debian 12 com rsyslog).

    Única edição: o nome do contêiner virou "lab-servidor".
    """
    result = parse_auth_log(Path(__file__).parent / "data" / "auth_bookworm_lab.log")
    assert (result.total_lines, result.unreadable_lines) == (179, 0)
    assert Counter((e.ip, e.success) for e in result.events) == {
        ("172.30.50.10", False): 12,
        ("172.30.50.11", False): 8,
        ("172.30.50.11", True): 1,
        ("172.30.50.12", False): 6,
        ("172.30.50.20", False): 6,
        ("172.30.50.20", True): 1,
        ("172.30.50.30", False): 1,
        ("172.30.50.30", True): 6,
    }


def test_lab_alerts_with_the_configured_rules() -> None:
    events = parse_auth_log(Path(__file__).parent / "data" / "auth_bookworm_lab.log").events
    found = detect(events, load_rules(ROOT / "config" / "rules.yaml"))
    assert sorted((a.ip[-2:], a.rule) for a in found) == [
        ("10", "brute_force_ssh"),
        ("11", "brute_force_ssh"),
        ("11", "success_after_failures"),
        ("20", "brute_force_ssh"),         # falso positivo: senha esquecida
        ("20", "success_after_failures"),  # falso positivo
    ]
