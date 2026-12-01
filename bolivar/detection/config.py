"""Leitura e conferência do rules.yaml."""

from dataclasses import dataclass
from pathlib import Path

import yaml

RULE_NAMES = ("brute_force_ssh", "success_after_failures")


class ConfigError(Exception):
    """Arquivo de regras ausente ou inválido."""


@dataclass(frozen=True)
class Rule:
    enabled: bool
    min_failures: int
    window_seconds: int


def _rule(name: str, data: object) -> Rule:
    expected = {"enabled", "min_failures", "window_seconds"}
    if not isinstance(data, dict) or set(data) != expected:
        raise ConfigError(f"A regra '{name}' precisa ter: {', '.join(sorted(expected))}")
    if not isinstance(data["enabled"], bool):
        raise ConfigError(f"'{name}.enabled' deve ser true ou false")
    for key in ("min_failures", "window_seconds"):
        # type() em vez de isinstance: em Python, True também conta como int.
        if type(data[key]) is not int or data[key] < 1:
            raise ConfigError(f"'{name}.{key}' deve ser um número inteiro maior que zero")
    return Rule(**data)


def load_rules(path: Path) -> dict[str, Rule]:
    try:
        # safe_load só cria dados simples; yaml.load poderia executar código.
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as error:
        raise ConfigError(f"Arquivo de regras não encontrado: {path}") from error
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"Não consegui ler as regras em {path}: {error}") from error
    if not isinstance(data, dict) or set(data) != set(RULE_NAMES):
        # Recusa nomes errados: uma regra com erro de digitação ficaria desligada em silêncio.
        raise ConfigError(f"O arquivo de regras precisa ter exatamente: {', '.join(RULE_NAMES)}")
    return {name: _rule(name, data[name]) for name in RULE_NAMES}
