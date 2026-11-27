"""Comunicação com a API do OpenRouter, usando só a biblioteca padrão do Python."""

import json
import logging
import os
import urllib.error
import urllib.request

from providers import ProviderError

URL = "https://openrouter.ai/api/v1/chat/completions"


def ask(messages, ai_settings):
    """Envia a conversa ao modelo e devolve o texto da resposta."""
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        raise ProviderError("Falta a chave: preencha OPENROUTER_API_KEY no arquivo .env")

    # O principal vem primeiro; os reservas são tentados na ordem, se ele falhar.
    models = [ai_settings["model"], *ai_settings.get("fallback_models", [])]
    body = {
        "models": models,
        "messages": messages,
        "temperature": ai_settings.get("temperature", 0.3),
        # Privacidade: se o settings.json não disser nada, vale o mais restritivo.
        "provider": {
            "data_collection": ai_settings.get("data_collection", "deny"),
            "zdr": ai_settings.get("zdr", False),
        },
    }
    request = urllib.request.Request(
        URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "assistant-client/0.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")[:300]
        raise ProviderError(f"OpenRouter recusou o pedido (HTTP {error.code}): {detail}")
    except (urllib.error.URLError, TimeoutError) as error:
        raise ProviderError(f"Sem conexão com o OpenRouter: {error}")
    except ValueError:
        raise ProviderError("O OpenRouter devolveu uma resposta que não é JSON")

    try:
        answer = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        # O OpenRouter pode devolver um erro mesmo com HTTP 200.
        raise ProviderError(f"Resposta sem texto do OpenRouter: {str(data)[:300]}")
    if not answer:
        raise ProviderError("O modelo devolveu uma resposta vazia. Tente de novo.")
    # Registra quem respondeu, para dar para saber quando um reserva foi usado.
    logging.getLogger("bolivar").info("Resposta de %s", data.get("model", "desconhecido"))
    return answer
