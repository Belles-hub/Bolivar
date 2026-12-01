"""Leitura do config/settings.yaml e do .env."""

import os
from pathlib import Path

import yaml
from pydantic import ValidationError

from bolivar.analysis import AiSettings
from bolivar.detection import ConfigError


def load_ai_settings(path: Path) -> AiSettings:
    """Sem o arquivo, valem os padrões (com o anonimizador ligado)."""
    if not path.exists():
        return AiSettings()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or set(data) != {"ai"}:
            raise ConfigError(f"{path} precisa ter só a seção 'ai'")
        return AiSettings.model_validate(data["ai"])
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValidationError) as error:
        raise ConfigError(f"Configuração inválida em {path}: {error}") from error


def load_env(path: Path) -> None:
    """Copia linhas CHAVE=valor do .env para as variáveis de ambiente, sem sobrescrever."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
