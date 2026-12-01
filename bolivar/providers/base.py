"""O contrato que todo provedor de IA segue.

Um provedor só recebe texto e devolve texto. Ele não decide nada, não valida
nada e não executa nada: isso fica no restante do Bolívar.
"""

from abc import ABC, abstractmethod


class ProviderError(Exception):
    """Falha ao falar com o provedor. A mensagem nunca contém a chave."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable  # True: vale tentar de novo (rede, servidor ocupado)


class BaseProvider(ABC):
    name: str

    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        """Envia as instruções e os dados e devolve a resposta em texto."""
