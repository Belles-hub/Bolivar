"""Comunicação com a API do Groq, usando só a biblioteca padrão do Python."""

import json
import logging
import os
import urllib.error
import urllib.request

from providers import ProviderError

URL = "https://api.groq.com/openai/v1/chat/completions"


def ask(messages, ai_settings):
    """Envia a conversa ao modelo e devolve o texto da resposta."""
    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key:
        raise ProviderError("Falta a chave: preencha GROQ_API_KEY no arquivo .env")

    body = {
        "model": ai_settings["model"],
        "messages": messages,
        "temperature": ai_settings.get("temperature", 0.3),
    }
    # Só alguns modelos aceitam este campo, então ele é opcional.
    if ai_settings.get("reasoning_effort"):
        body["reasoning_effort"] = ai_settings["reasoning_effort"]

    request = urllib.request.Request(
        URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            # O User-Agent padrão do urllib costuma ser bloqueado.
            "User-Agent": "assistant-client/0.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")[:300]
        raise ProviderError(f"Groq recusou o pedido (HTTP {error.code}): {detail}")
    except (urllib.error.URLError, TimeoutError) as error:
        raise ProviderError(f"Sem conexão com o Groq: {error}")
    except ValueError:
        raise ProviderError("O Groq devolveu uma resposta que não é JSON")

    try:
        answer = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise ProviderError(f"Resposta sem texto do Groq: {str(data)[:300]}")
    if not answer:
        raise ProviderError("O modelo devolveu uma resposta vazia. Tente de novo.")
    logging.getLogger("bolivar").info("Resposta de %s", data.get("model", "desconhecido"))
    return answer
