"""Provedor Groq, usando só a biblioteca padrão do Python."""

import http.client
import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable

from bolivar.providers.base import BaseProvider, ProviderError

URL = "https://api.groq.com/openai/v1/chat/completions"
KEY_VARIABLE = "GROQ_API_KEY"
MAX_RESPONSE_BYTES = 200_000
MAX_OUTPUT_TOKENS = 2000


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Seguir um redirecionamento levaria a chave para outro endereço."""

    def redirect_request(self, *args: object) -> None:
        return None


class GroqProvider(BaseProvider):
    name = "groq"

    def __init__(self, model: str, timeout_seconds: int, reasoning_effort: str | None = None,
                 open_url: Callable | None = None) -> None:
        # A chave vem só da variável de ambiente; nunca de parâmetro ou arquivo de código.
        self._key = os.environ.get(KEY_VARIABLE, "").strip()
        if not self._key:
            raise ProviderError(f"falta a variável de ambiente {KEY_VARIABLE} (copie .env.example para .env e preencha {KEY_VARIABLE})")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.reasoning_effort = reasoning_effort
        self._open = open_url or urllib.request.build_opener(_NoRedirect).open

    def complete(self, system: str, user: str) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "temperature": 0,
            "max_completion_tokens": MAX_OUTPUT_TOKENS,
            "response_format": {"type": "json_object"},
        }
        if self.reasoning_effort:  # só alguns modelos aceitam
            body["reasoning_effort"] = self.reasoning_effort
        request = urllib.request.Request(
            URL,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self._key}",
                "Content-Type": "application/json",
                "User-Agent": "assistant-client/0.1",  # o padrão do urllib costuma ser bloqueado
            },
        )
        # As mensagens de erro não repetem o que o servidor mandou nem o pedido.
        try:
            with self._open(request, timeout=self.timeout_seconds) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            retryable = error.code == 429 or error.code >= 500
            raise ProviderError(f"Groq recusou o pedido (HTTP {error.code})",
                                retryable=retryable) from None
        except (OSError, http.client.HTTPException):  # inclui timeout e falta de rede
            raise ProviderError("sem conexão com o Groq ou tempo esgotado",
                                retryable=True) from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ProviderError("o Groq devolveu uma resposta grande demais")
        try:
            answer = json.loads(raw)["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise ProviderError("o Groq devolveu uma resposta inesperada") from None
        if not isinstance(answer, str) or not answer.strip():
            raise ProviderError("o modelo devolveu uma resposta vazia", retryable=True)
        return answer
