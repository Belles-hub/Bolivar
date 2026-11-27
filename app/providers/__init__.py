"""Camada de provedores de IA.

Cada provedor é um módulo com a função ask(messages, ai_settings).
Para adicionar outro, crie o módulo e registre-o em get_provider.
"""


class ProviderError(Exception):
    """Falha ao falar com o provedor de IA."""


def get_provider(name):
    from providers import groq, openrouter

    available = {"groq": groq.ask, "openrouter": openrouter.ask}
    if name not in available:
        raise ProviderError(f"Provedor '{name}' não suportado. Use: {', '.join(available)}")
    return available[name]
