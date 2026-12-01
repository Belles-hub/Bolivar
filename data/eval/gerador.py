"""Gera logs SINTÉTICOS rotulados a partir de uma lista de atores.

Cada ator é um IP com um comportamento e um rótulo de intenção:
"forca_bruta", "comprometimento" (tentou e entrou) ou "legitimo".
O rótulo descreve o que o ator queria, não o que as regras detectam.
"""

import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

LABELS = ("forca_bruta", "comprometimento", "legitimo")


@dataclass(frozen=True)
class Attempt:
    offset: float  # segundos desde o começo do ator
    success: bool
    user: str
    invalid: bool = False
    method: str = "password"


@dataclass(frozen=True)
class Actor:
    ip: str
    label: str
    description: str
    start: int  # segundos desde 00:00
    attempts: list[Attempt]


def tries(count: int, gap: float, user: str = "root", *, then_success: bool = False,
          jitter: float = 0, seed: int = 0, invalid: bool = False) -> list[Attempt]:
    """'count' falhas espaçadas por 'gap' segundos; opcionalmente um sucesso depois."""
    rng = random.Random(seed)
    items, offset = [], 0.0
    for _ in range(count):
        items.append(Attempt(offset, False, user, invalid))
        offset += gap + rng.uniform(-jitter, jitter)
    if then_success:
        items.append(Attempt(offset, True, user))
    return items


def write_set(folder: Path, actors: list[Actor], day: datetime) -> None:
    """Grava auth.log (linhas em ordem de horário) e rotulos.yaml."""
    folder.mkdir(parents=True, exist_ok=True)
    assert len({a.ip for a in actors}) == len(actors), "IP repetido entre atores"
    events = []
    for number, actor in enumerate(actors):
        assert actor.label in LABELS
        for position, attempt in enumerate(actor.attempts):
            when = day + timedelta(seconds=actor.start + attempt.offset)
            events.append((when, number, position, actor, attempt))
    events.sort(key=lambda item: item[:3])

    lines = ["# DADOS SINTÉTICOS gerados por data/eval/gerador.py. Não vieram de um servidor."]
    for when, number, position, actor, attempt in events:
        result = "Accepted" if attempt.success else "Failed"
        invalid = "invalid user " if attempt.invalid else ""
        stamp = f"{when:%b} {when.day:2d} {when:%H:%M:%S}"
        process = f"sshd[{1000 + number * 100 + position}]"
        lines.append(f"{stamp} lab {process}: {result} {attempt.method} for {invalid}"
                     f"{attempt.user} from {actor.ip} port {40000 + position} ssh2")
        if attempt.success:
            lines.append(f"{stamp} lab {process}: pam_unix(sshd:session): session opened "
                         f"for user {attempt.user}(uid=1000) by (uid=0)")
    (folder / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    labels = ["# Rótulo de intenção de cada IP, definido por quem escreveu o cenário."]
    for actor in actors:
        labels.append(f'"{actor.ip}": {{rotulo: {actor.label}, descricao: "{actor.description}"}}')
    (folder / "rotulos.yaml").write_text("\n".join(labels) + "\n", encoding="utf-8", newline="\n")
