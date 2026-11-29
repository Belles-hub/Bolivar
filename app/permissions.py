"""Permissões do settings.json e registro de auditoria, em um só lugar.

A auditoria anota o que foi autorizado, cancelado ou recusado, nunca o conteúdo.
"""

import logging


class PermissionDenied(Exception):
    """A permissão necessária está desligada."""


def audit(event):
    logging.getLogger("bolivar").info("AUDITORIA %s", event)


def require(settings, *names):
    """Só passa se todas as permissões estiverem exatamente como true."""
    for name in names:
        if settings.get("permissions", {}).get(name) is not True:
            audit(f"recusado: permissão {name} desligada")
            raise PermissionDenied(
                f"Recusado: a permissão '{name}' está desligada no settings.json"
            )
