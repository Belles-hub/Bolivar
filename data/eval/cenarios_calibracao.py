"""Conjunto de CALIBRAÇÃO: usado para escolher os limites das regras.

Rodar: python data/eval/cenarios_calibracao.py
"""

from datetime import datetime
from pathlib import Path

from gerador import Actor, Attempt, tries, write_set

HOUR = 3600


def typo(user: str, wrong: int, gap: float = 9) -> list[Attempt]:
    return tries(wrong, gap, user, then_success=True)


ACTORS = [
    Actor("203.0.113.110", "forca_bruta", "rapido, 40 tentativas", 1 * HOUR, tries(40, 1)),
    Actor("203.0.113.111", "forca_bruta", "a cada 5 s", 2 * HOUR, tries(15, 5, "admin", invalid=True)),
    Actor("203.0.113.112", "forca_bruta", "a cada 20 s", 3 * HOUR, tries(14, 20)),
    Actor("203.0.113.113", "forca_bruta", "lento, a cada 70 s", 4 * HOUR, tries(12, 70)),
    Actor("203.0.113.114", "forca_bruta", "muito lento, a cada 15 min", 5 * HOUR, tries(8, 900)),
    Actor("203.0.113.115", "forca_bruta", "irregular", 8 * HOUR, tries(18, 15, jitter=12, seed=3)),
    Actor("203.0.113.116", "forca_bruta", "rajada de 5", 9 * HOUR, tries(5, 3)),
    Actor("203.0.113.130", "comprometimento", "rapido e entrou", 10 * HOUR,
          tries(12, 1.5, "deploy", then_success=True)),
    Actor("203.0.113.131", "comprometimento", "a cada 45 s e entrou", 11 * HOUR,
          tries(9, 45, "ana", then_success=True)),
    Actor("203.0.113.132", "comprometimento", "6 palpites e entrou", 12 * HOUR,
          tries(6, 4, "bruno", then_success=True)),
    Actor("192.0.2.140", "legitimo", "5 erros em 1 min e entrou", 13 * HOUR, typo("diego", 5, 12)),
    Actor("192.0.2.141", "legitimo", "script com senha antiga, a cada 30 s", 14 * HOUR,
          tries(10, 30, "backup")),
    Actor("192.0.2.142", "legitimo", "3 erros e entrou", 15 * HOUR, typo("elisa", 3)),
    Actor("192.0.2.143", "legitimo", "4 erros e desistiu", 16 * HOUR, tries(4, 20, "gabi")),
    Actor("192.0.2.150", "legitimo", "automacao por chave", 300,
          [Attempt(n * 300, True, "deploy", method="publickey") for n in range(200)]),
    *[Actor(f"192.0.2.{160 + n}", "legitimo", "erra ate duas vezes e entra",
            8 * HOUR + n * 650, typo(f"user{n}", n % 3)) for n in range(15)],
]

if __name__ == "__main__":
    write_set(Path(__file__).parent / "calibracao", ACTORS, datetime(2026, 2, 3))
