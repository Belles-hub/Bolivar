"""Precisão, recall e taxa de falsos positivos, contando cada IP uma vez.

- precisão: dos IPs alertados, quantos eram mesmo ataque;
- recall: dos IPs que atacaram, quantos geraram alerta;
- taxa de falsos positivos: dos IPs legítimos, quantos geraram alerta.
"""

import math
from dataclasses import dataclass
from pathlib import Path

import yaml

from bolivar.detection import Rule, detect
from bolivar.ingestion import AuthEvent, parse_auth_log

LABELS = {"forca_bruta", "comprometimento", "legitimo"}
# Que rótulos cada medida considera positivos, e quais regras contam como alarme.
MEASURES = {
    "brute_force_ssh": ({"forca_bruta", "comprometimento"}, {"brute_force_ssh"}),
    "success_after_failures": ({"comprometimento"}, {"success_after_failures"}),
    "qualquer_alerta": ({"forca_bruta", "comprometimento"},
                        {"brute_force_ssh", "success_after_failures"}),
}


@dataclass(frozen=True)
class Score:
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def f1(self) -> float:
        total = 2 * self.tp + self.fp + self.fn
        return 2 * self.tp / total if total else 0.0


def load_set(folder: Path) -> tuple[list[AuthEvent], dict[str, dict]]:
    result = parse_auth_log(folder / "auth.log", year=2026)
    labels = yaml.safe_load((folder / "rotulos.yaml").read_text(encoding="utf-8"))
    if result.unreadable_lines:
        raise ValueError(f"{folder}: {result.unreadable_lines} linha(s) não reconhecida(s)")
    unlabeled = {event.ip for event in result.events} - set(labels)
    if unlabeled or any(item["rotulo"] not in LABELS for item in labels.values()):
        raise ValueError(f"{folder}: IP sem rótulo válido {sorted(unlabeled)}")
    return result.events, labels


def alerted_ips(events: list[AuthEvent], rules: dict[str, Rule]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {name: set() for name in rules}
    for alert in detect(events, rules):
        found[alert.rule].add(alert.ip)
    return found


def score(labels: dict[str, dict], found: dict[str, set[str]], measure: str) -> Score:
    positive_labels, rule_names = MEASURES[measure]
    alerted = set().union(*(found[name] for name in rule_names))
    positive = {ip for ip, item in labels.items() if item["rotulo"] in positive_labels}
    if measure == "success_after_failures":
        # Um ataque sem sucesso não é um comprometimento: alertar nele também é erro.
        negative = set(labels) - positive
    else:
        negative = {ip for ip, item in labels.items() if item["rotulo"] == "legitimo"}
    return Score(len(positive & alerted), len(negative & alerted),
                 len(positive - alerted), len(negative - alerted))


def percent(part: int, whole: int, *, up: bool = False) -> str:
    """Fração e porcentagem. Nunca arredonda a favor do detector."""
    if not whole:
        return "sem casos"
    value = (math.ceil if up else math.floor)(part * 1000 / whole) / 10
    return f"{part}/{whole} = {value:.1f}%"


def row(name: str, item: Score) -> str:
    return (f"| {name} | {item.tp} | {item.fp} | {item.fn} | {item.tn} "
            f"| {percent(item.tp, item.tp + item.fp)} | {percent(item.tp, item.tp + item.fn)} "
            f"| {percent(item.fp, item.fp + item.tn, up=True)} |")


HEADER = ("| medida | VP | FP | FN | VN | precisão | recall | falsos positivos |\n"
          "|---|---|---|---|---|---|---|---|")
