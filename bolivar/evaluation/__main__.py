"""python -m bolivar.evaluation calibrar | testar

Critério de calibração, fixado antes de rodar, para cada regra no conjunto de
calibração: 1) maior F1; 2) menos falsos positivos; 3) mais perto do padrão atual.
"""

import argparse
import itertools
import sys
from pathlib import Path

from bolivar.detection import Rule, load_rules
from bolivar.evaluation.metrics import (HEADER, MEASURES, Score, alerted_ips, load_set, row,
                                        score)

ORIGINAL = {"brute_force_ssh": Rule(True, 5, 60), "success_after_failures": Rule(True, 5, 600)}
GRID = {
    "brute_force_ssh": (range(3, 11), (30, 60, 120, 300, 600, 900)),
    "success_after_failures": (range(3, 11), (60, 300, 600, 900, 1800, 3600)),
}


def calibrate(folder: Path) -> None:
    events, labels = load_set(folder)
    for name, (failures, windows) in GRID.items():
        default = ORIGINAL[name]
        results: list[tuple[Rule, Score]] = []
        for minimum, window in itertools.product(failures, windows):
            rules = {**ORIGINAL, name: Rule(True, minimum, window)}
            results.append((rules[name], score(labels, alerted_ips(events, rules), name)))
        results.sort(key=lambda item: (
            -item[1].f1, item[1].fp,
            abs(item[0].min_failures - default.min_failures),
            abs(item[0].window_seconds - default.window_seconds)))
        print(f"\n## {name}\n\n{HEADER}")
        current = score(labels, alerted_ips(events, ORIGINAL), name)
        print(row(f"padrão {default.min_failures} em {default.window_seconds} s", current))
        for rule, item in results[:5]:
            print(row(f"{rule.min_failures} em {rule.window_seconds} s", item))


def evaluate(folder: Path, rules_file: Path) -> None:
    events, labels = load_set(folder)
    rules = load_rules(rules_file)
    found = alerted_ips(events, rules)
    print(HEADER)
    for measure in MEASURES:
        print(row(measure, score(labels, found, measure)))
    print("\nErros, um por IP:")
    for ip, item in labels.items():
        alerts = sorted(name for name, ips in found.items() if ip in ips)
        attack = item["rotulo"] != "legitimo"
        wrong_compromise = ((item["rotulo"] == "comprometimento")
                            != ("success_after_failures" in alerts))
        if attack != bool(alerts) or wrong_compromise:
            print(f"- {item['rotulo']}: {item['descricao']} -> {', '.join(alerts) or 'nada'}")


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m bolivar.evaluation")
    parser.add_argument("action", choices=("calibrar", "testar"))
    parser.add_argument("--data", type=Path, default=Path("data/eval"))
    parser.add_argument("--rules", type=Path, default=Path("config/rules.yaml"))
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if args.action == "calibrar":
        calibrate(args.data / "calibracao")  # nunca lê o conjunto de teste
    else:
        evaluate(args.data / "teste", args.rules)
    return 0


if __name__ == "__main__":
    sys.exit(main())
