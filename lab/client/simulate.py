"""Simulador de logins contra o servidor DO LABORATÓRIO, e só contra ele.

Não é uma ferramenta de ataque: o alvo é fixo, as contas e senhas são as do
laboratório, e ele se recusa a rodar fora da rede isolada.
"""

import argparse
import ipaddress
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Mapping

TARGET_IP = "172.30.50.2"  # o servidor do docker-compose. Não é configurável.
LAB_NETWORK = ipaddress.ip_network("172.30.50.0/24")
PORT = 22
WRONG = "senha-errada-de-proposito"


class RefusedTarget(Exception):
    """Alvo diferente do laboratório, ou execução fora dele."""


def local_address(target: str) -> str:
    """O IP que este computador usaria para falar com o alvo (não envia nada)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((target, PORT))
        return probe.getsockname()[0]


def check_target(target: str, env: Mapping[str, str] = os.environ,
                 source: Callable[[str], str] = local_address) -> None:
    if target != TARGET_IP:
        raise RefusedTarget(f"alvo recusado: só {TARGET_IP}, o servidor do laboratório")
    if env.get("BOLIVAR_LAB") != "1":
        raise RefusedTarget("execução recusada: rode pelo docker compose do laboratório")
    if ipaddress.ip_address(source(target)) not in LAB_NETWORK:
        raise RefusedTarget("execução recusada: este computador não está na rede do laboratório")


def attempt(target: str, user: str, password: str) -> bool:
    """Uma tentativa de login. Devolve True se entrou."""
    check_target(target)  # conferido em toda tentativa
    command = [
        "sshpass", "-e", "ssh", "-F", "/dev/null",  # ignora configurações que mudem o destino
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
        "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=5",
        "-o", "LogLevel=ERROR", f"{user}@{TARGET_IP}", "true",
    ]
    done = subprocess.run(command, env={**os.environ, "SSHPASS": password},
                          capture_output=True, timeout=30)
    return done.returncode == 0


def right(user: str) -> str:
    return f"lab-descartavel-{user}"


# Cada passo: (usuário, senha correta?, espera depois em segundos)
SCENARIOS: dict[str, list[tuple[str, bool, float]]] = {
    "forca_bruta": [(user, False, 1) for user in ("root", "admin", "test", "ana") * 3],
    "comprometimento": [("deploy", False, 2)] * 8 + [("deploy", True, 0)],
    "lento": [("bruno", False, 90)] * 6,
    "senha_esquecida": [("ana", False, 6)] * 6 + [("ana", True, 0)],
    "uso_normal": [("bruno", True, 5)] * 5 + [("ana", False, 4), ("ana", True, 0)],
}


def wait_for_server(tries: int = 60) -> None:
    check_target(TARGET_IP)
    for _ in range(tries):
        try:
            with socket.create_connection((TARGET_IP, PORT), timeout=2):
                return
        except OSError:
            time.sleep(1)
    raise RefusedTarget("o servidor do laboratório não respondeu")


def main(argv: list[str] | None = None) -> int:
    # Não existe opção de alvo: qualquer argumento a mais é recusado.
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("scenario", choices=sorted(SCENARIOS))
    scenario = parser.parse_args(argv).scenario
    try:
        wait_for_server()
        for user, correct, pause in SCENARIOS[scenario]:
            entered = attempt(TARGET_IP, user, right(user) if correct else WRONG)
            print(f"{scenario}: {user} -> {'entrou' if entered else 'falhou'}", flush=True)
            time.sleep(pause)
    except RefusedTarget as error:
        print(error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
