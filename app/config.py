"""Leitura das configurações (settings.json) e dos segredos (.env)."""

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETTINGS_FILE = ROOT / "config" / "settings.json"
ENV_FILE = ROOT / ".env"


class ConfigError(Exception):
    """Configuração ausente ou inválida."""


def load_settings(path=SETTINGS_FILE):
    try:
        settings = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise ConfigError(f"Arquivo não encontrado: {path}")
    except json.JSONDecodeError as error:
        raise ConfigError(f"JSON inválido em {path}, linha {error.lineno}: {error.msg}")

    for section, keys in {"bot": ["name", "version"], "ai": ["provider", "model"]}.items():
        for key in keys:
            if not settings.get(section, {}).get(key):
                raise ConfigError(f"Falta preencher '{section}.{key}' em {path.name}")
    return settings


def load_env(path=ENV_FILE):
    """Carrega linhas CHAVE=valor do .env para as variáveis de ambiente."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
