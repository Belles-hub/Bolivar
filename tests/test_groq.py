"""O provedor Groq testado sem internet: a abertura da URL é substituída."""

import io
import json
import urllib.error

import pytest

from bolivar.providers import ProviderError
from bolivar.providers.groq import MAX_RESPONSE_BYTES, URL, GroqProvider

KEY = "chave-falsa-de-teste"


class FakeOpen:
    def __init__(self, result: bytes | Exception) -> None:
        self.result = result

    def __call__(self, request: object, timeout: int) -> io.BytesIO:
        self.request, self.timeout = request, timeout
        if isinstance(self.result, Exception):
            raise self.result
        return io.BytesIO(self.result)


def provider(monkeypatch: pytest.MonkeyPatch, result: bytes | Exception) -> GroqProvider:
    monkeypatch.setenv("GROQ_API_KEY", KEY)
    return GroqProvider("modelo", 7, "low", open_url=FakeOpen(result))


def reply(content: object) -> bytes:
    return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


def test_sends_the_request_with_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    groq = provider(monkeypatch, reply('{"a": 1}'))
    assert groq.complete("regras", "dados") == '{"a": 1}'
    request = groq._open.request
    assert request.full_url == URL and groq._open.timeout == 7
    assert request.get_header("Authorization") == f"Bearer {KEY}"
    body = json.loads(request.data)
    assert [m["content"] for m in body["messages"]] == ["regras", "dados"]
    assert body["response_format"] == {"type": "json_object"}


def test_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="GROQ_API_KEY"):
        GroqProvider("modelo", 7)


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL, code, "erro", None, io.BytesIO(f"eco {KEY}".encode()))


@pytest.mark.parametrize("result, retryable", [
    (http_error(401), False),
    (http_error(302), False),
    (http_error(429), True),
    (http_error(503), True),
    (TimeoutError(), True),
    (urllib.error.URLError("sem rede"), True),
    (b"nao e json", False),
    (b"{}", False),
    (reply(""), True),
    (b"x" * (MAX_RESPONSE_BYTES + 1), False),
])
def test_failures_become_provider_errors(monkeypatch: pytest.MonkeyPatch,
                                         result: bytes | Exception, retryable: bool) -> None:
    with pytest.raises(ProviderError) as caught:
        provider(monkeypatch, result).complete("a", "b")
    assert caught.value.retryable is retryable
    assert KEY not in str(caught.value)
