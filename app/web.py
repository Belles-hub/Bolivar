"""Interface no navegador, acessível só neste computador.

Proteções: o servidor escuta apenas em 127.0.0.1, confere o cabeçalho Host e
exige um código sorteado a cada execução. Nada vai para a IA sem um clique.
"""

import hmac
import json
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from analyzer import AnalysisError, build_question, summarize
from config import ROOT, ConfigError, load_env, load_settings
from context import build_system_prompt
from diagnostic import DiagnosticError, collect, report
from logger import setup_logger
from memory import MemoryStoreError, forget, listing, load, remember, with_memory
from monitor import check_news
from permissions import PermissionDenied, audit, require
from providers import ProviderError, get_provider

PAGE = ROOT / "app" / "web.html"
# O navegador só escolhe entre estes arquivos; não informa caminhos.
LOG_FILES = {
    "real": ROOT / "logs" / "pfirewall.log",
    "exemplo": ROOT / "examples" / "pfirewall_exemplo.log",
}
MAX_BODY = 20_000


class Refused(Exception):
    """Pedido que não pode ser atendido; a mensagem vai para a tela."""


class Assistant:
    """O que a tela pode pedir. Guarda o histórico só na memória."""

    def __init__(self, settings, ask, log):
        self.settings, self.ask, self.log = settings, ask, log
        prompt = build_system_prompt(settings) + (
            "O usuário está na versão em página, onde não há comandos: no lugar deles, "
            "indique os botões 'Verificar agora', 'Meu computador' e 'O que mudou?' e a parte 'Memória'."
        )
        self.messages = [{"role": "system", "content": prompt}]
        self.pending = None
        self.lock = threading.Lock()

    def _talk(self, text):
        with self.lock:
            messages = [*self.messages, {"role": "user", "content": text}]
            answer = self.ask(with_memory(messages, self.settings), self.settings["ai"])
            self.messages = [*messages, {"role": "assistant", "content": answer}]
        return {"answer": answer}

    def diagnostic(self, _data):
        require(self.settings, "system_diagnostics")
        audit("executado: diagnóstico do computador")
        return {"text": report(collect())}

    def news(self, _data):
        require(self.settings, "read_logs", "network_analysis")
        audit("executado: novidades do firewall")
        with self.lock:
            return {"text": check_news()}

    def preview(self, data):
        require(self.settings, "read_logs", "network_analysis")
        path = LOG_FILES.get(data.get("source"))
        if path is None:
            raise Refused("Arquivo não reconhecido")
        summary = summarize(path)
        # Guarda o resumo para que o enviado seja exatamente o que foi mostrado.
        self.pending = (secrets.token_hex(8), summary)
        age = time.strftime("%d/%m/%Y %H:%M", time.localtime(path.stat().st_mtime))
        return {"id": self.pending[0], "summary": summary, "copied": age}

    def send(self, data):
        require(self.settings, "read_logs", "network_analysis")
        if not self.pending or data.get("id") != self.pending[0]:
            raise Refused("Gere o resumo de novo antes de enviar")
        audit("autorizado: envio do resumo do firewall")
        result = self._talk(build_question(self.pending[1]))
        self.pending = None
        return result

    def cancel(self, _data):
        if self.pending:
            audit("cancelado: envio do resumo do firewall")
            self.pending = None
        return {}

    def memories(self, _data):
        require(self.settings, "memory")
        return {"text": listing(load())}

    def remember(self, data):
        with self.lock:
            remember(self.settings, data.get("text", ""))
        return self.memories(data)

    def forget(self, data):
        with self.lock:
            forget(self.settings, data.get("number"))
        return self.memories(data)

    def chat(self, data):
        text = str(data.get("text", "")).strip()
        if not text:
            raise Refused("Escreva uma pergunta")
        return self._talk(text)


def create_server(assistant, token, port=0):
    routes = {
        "/api/diagnostico": assistant.diagnostic,
        "/api/novidades": assistant.news,
        "/api/resumo": assistant.preview,
        "/api/enviar": assistant.send,
        "/api/cancelar": assistant.cancel,
        "/api/conversa": assistant.chat,
        "/api/memoria": assistant.memories,
        "/api/lembrar": assistant.remember,
        "/api/esquecer": assistant.forget,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Não registra pedidos nem conteúdo.

        def _reply(self, status, body, content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, data):
            self._reply(status, json.dumps(data).encode("utf-8"))

        def _local_host(self):
            return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

        def do_GET(self):
            if not self._local_host() or self.path != "/":
                return self._json(404, {"error": "Não encontrado"})
            self._reply(200, PAGE.read_bytes(), "text/html")

        def do_POST(self):
            given = self.headers.get("X-Token", "").encode("utf-8", errors="replace")
            if not self._local_host() or not hmac.compare_digest(given, token.encode()):
                return self._json(403, {"error": "Acesso negado. Abra o Bolívar de novo."})
            action = routes.get(self.path)
            if action is None:
                return self._json(404, {"error": "Não encontrado"})
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 <= length <= MAX_BODY:
                    return self._json(413, {"error": "Texto grande demais"})
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
                result = action(data)
            except ValueError:
                return self._json(400, {"error": "Pedido inválido"})
            except (Refused, PermissionDenied, MemoryStoreError, AnalysisError, DiagnosticError, ProviderError) as error:
                assistant.log.error("%s", error)
                return self._json(400, {"error": str(error)})
            self._json(200, result)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main():
    log = setup_logger()
    try:
        load_env()
        settings = load_settings()
        ask = get_provider(settings["ai"]["provider"])
    except (ConfigError, ProviderError) as error:
        log.error("Falha ao iniciar: %s", error)
        print(f"Erro: {error}")
        return 1

    token = secrets.token_urlsafe(24)
    server = create_server(Assistant(settings, ask, log), token)
    # O código vai depois do '#', parte que o navegador não envia ao servidor.
    url = f"http://127.0.0.1:{server.server_port}/#{token}"
    print("Bolívar aberto no navegador. Feche esta janela para encerrar.")
    print(f"Se não abrir sozinho, copie este endereço: {url}")
    log.info("Interface web iniciada")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        log.info("Interface web encerrada")
    return 0


if __name__ == "__main__":
    sys.exit(main())
