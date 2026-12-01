"""O simulador não pode atingir nada além do laboratório. Nada aqui usa a rede."""

import importlib.util
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("simulate", ROOT / "lab/client/simulate.py")
simulate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(simulate)

LAB = {"BOLIVAR_LAB": "1"}
COMPOSE = yaml.safe_load((ROOT / "lab/docker-compose.yml").read_text(encoding="utf-8"))


def inside(target: str) -> str:
    return "172.30.50.10"


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list:
    """Registra qualquer tentativa de executar ssh ou abrir conexão."""
    calls: list = []
    monkeypatch.setattr(simulate.subprocess, "run", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(simulate.socket, "create_connection", lambda *a, **k: calls.append(a))
    return calls


@pytest.mark.parametrize("target", [
    "192.168.0.1", "8.8.8.8", "127.0.0.1", "localhost", "ssh-server", "exemplo.com",
    "172.30.50.3", "172.30.50.2 ", "-oProxyCommand=x", "",
])
def test_any_other_target_is_refused(target: str, no_network: list) -> None:
    with pytest.raises(simulate.RefusedTarget):
        simulate.check_target(target, LAB, inside)
    with pytest.raises(simulate.RefusedTarget):
        simulate.attempt(target, "root", "x")
    assert no_network == []


def test_the_right_target_only_works_inside_the_lab() -> None:
    simulate.check_target(simulate.TARGET_IP, LAB, inside)
    with pytest.raises(simulate.RefusedTarget):
        simulate.check_target(simulate.TARGET_IP, {}, inside)
    with pytest.raises(simulate.RefusedTarget):  # um 172.30.50.2 alcançado de outra rede
        simulate.check_target(simulate.TARGET_IP, LAB, lambda _: "192.168.0.15")


def test_outside_the_lab_nothing_runs(no_network: list, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BOLIVAR_LAB", raising=False)
    assert simulate.main(["forca_bruta"]) == 2
    assert no_network == []


@pytest.mark.parametrize("arguments", [
    ["forca_bruta", "--target", "8.8.8.8"], ["forca_bruta", "8.8.8.8"], ["8.8.8.8"],
])
def test_there_is_no_way_to_pass_a_target(arguments: list[str], no_network: list) -> None:
    with pytest.raises(SystemExit):
        simulate.main(arguments)
    assert no_network == []


def test_compose_is_isolated() -> None:
    assert COMPOSE["networks"]["lab"]["internal"] is True
    for name, service in COMPOSE["services"].items():
        assert "ports" not in service and "network_mode" not in service, name
        assert "privileged" not in service and "volumes" not in service, name
        assert list(service["networks"]) == ["lab"], name
    server = COMPOSE["services"]["servidor"]["networks"]["lab"]["ipv4_address"]
    assert server == simulate.TARGET_IP


def test_every_client_has_a_scenario_and_a_label() -> None:
    labels = yaml.safe_load((ROOT / "lab/rotulos.yaml").read_text(encoding="utf-8"))
    clients = {name: s for name, s in COMPOSE["services"].items() if name != "servidor"}
    assert {s["command"][0] for s in clients.values()} == set(simulate.SCENARIOS)
    assert {s["networks"]["lab"]["ipv4_address"] for s in clients.values()} == set(labels)
    assert all(re.match(r"^172\.30\.50\.\d+$", ip) for ip in labels)
