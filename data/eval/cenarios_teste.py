"""CONJUNTO DE TESTE FINAL. Escrito antes da calibração. NÃO AJUSTAR.

Qualquer mudança depois de ver resultados invalida as métricas. Os arquivos gerados
têm o hash guardado em teste/SHA256 e conferido por um teste automático.
Rodar: python data/eval/cenarios_teste.py
"""

from datetime import datetime
from pathlib import Path

from gerador import Actor, Attempt, tries, write_set

HOUR = 3600


def typo(user: str, wrong: int, gap: float = 7) -> list[Attempt]:
    return tries(wrong, gap, user, then_success=True)


ACTORS = [
    # Força bruta, sem sucesso
    Actor("203.0.113.10", "forca_bruta", "rapido, 30 tentativas", 1 * HOUR, tries(30, 1.5)),
    Actor("203.0.113.11", "forca_bruta", "medio, 12 tentativas a cada 8 s", 2 * HOUR,
          tries(12, 8, "admin", invalid=True)),
    Actor("203.0.113.12", "forca_bruta", "lento, 15 tentativas a cada 90 s", 3 * HOUR,
          tries(15, 90)),
    Actor("203.0.113.13", "forca_bruta", "muito lento, 10 tentativas a cada 10 min", 4 * HOUR,
          tries(10, 600)),
    Actor("203.0.113.14", "forca_bruta", "um palpite em 6 contas", 6 * HOUR,
          [Attempt(i * 2, False, user, True) for i, user in
           enumerate(("test", "oracle", "git", "backup", "guest", "pi"))]),
    Actor("203.0.113.15", "forca_bruta", "rajada curta de 4 tentativas", 7 * HOUR, tries(4, 2)),
    Actor("203.0.113.16", "forca_bruta", "ritmo irregular, 5 a 40 s", 8 * HOUR,
          tries(20, 22, jitter=17, seed=11)),
    *[Actor(f"198.51.100.{20 + n}", "forca_bruta", "distribuido, 3 tentativas deste IP",
            9 * HOUR + n * 15, tries(3, 20)) for n in range(4)],
    # Comprometimento
    Actor("203.0.113.30", "comprometimento", "rapido e entrou", 10 * HOUR,
          tries(9, 2, "deploy", then_success=True)),
    Actor("203.0.113.31", "comprometimento", "lento (a cada 2 min) e entrou", 11 * HOUR,
          tries(8, 120, "ana", then_success=True)),
    Actor("203.0.113.32", "comprometimento", "acertou na quarta tentativa", 12 * HOUR,
          tries(3, 3, "bruno", then_success=True)),
    Actor("203.0.113.33", "comprometimento", "a cada 10 s e entrou", 13 * HOUR,
          tries(10, 10, "carla", then_success=True)),
    # Uso legítimo difícil
    Actor("192.0.2.40", "legitimo", "esqueceu a senha: 6 erros em 40 s", 14 * HOUR,
          typo("diego", 6)),
    Actor("192.0.2.41", "legitimo", "script com senha antiga, 8 falhas", 15 * HOUR,
          tries(8, 5, "backup")),
    Actor("192.0.2.42", "legitimo", "4 erros em 5 min e entrou", 16 * HOUR,
          typo("elisa", 4, 75)),
    Actor("192.0.2.43", "legitimo", "rede compartilhada: 5 pessoas erram uma vez",
          17 * HOUR, [item for n, user in enumerate(("f1", "f2", "f3", "f4", "f5"))
                      for item in (Attempt(n * 8, False, user), Attempt(n * 8 + 4, True, user))]),
    Actor("192.0.2.44", "legitimo", "3 erros e desistiu", 18 * HOUR, tries(3, 15, "gabi")),
    # Uso normal volumoso
    Actor("192.0.2.50", "legitimo", "automacao por chave, 300 acessos", 600,
          [Attempt(n * 240, True, "deploy", method="publickey") for n in range(300)]),
    *[Actor(f"192.0.2.{60 + n}", "legitimo", "erra uma ou duas vezes e entra",
            8 * HOUR + n * 700, typo(f"user{n}", 1 + n % 2)) for n in range(10)],
    *[Actor(f"192.0.2.{80 + n}", "legitimo", "entra sem errar varias vezes",
            9 * HOUR + n * 400, [Attempt(i * 1800, True, f"func{n}") for i in range(6)])
      for n in range(10)],
]

if __name__ == "__main__":
    write_set(Path(__file__).parent / "teste", ACTORS, datetime(2026, 3, 10))
