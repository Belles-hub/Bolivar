"""Apelidos (ip_1, usuario_1) iguais durante uma execução.

O mapa entre apelido e valor real fica só na memória, nunca é gravado.
"""


class Anonymizer:
    def __init__(self) -> None:
        self._markers: dict[tuple[str, str], str] = {}

    def marker(self, kind: str, value: str) -> str:
        """kind é "ip" ou "usuario"."""
        if (kind, value) not in self._markers:
            number = sum(1 for other, _ in self._markers if other == kind) + 1
            self._markers[kind, value] = f"{kind}_{number}"
        return self._markers[kind, value]
