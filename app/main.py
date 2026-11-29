"""Ponto de entrada do Bolívar Trask: um chat no terminal."""

import sys

from analyzer import AnalysisError, build_question, summarize
from config import ConfigError, load_env, load_settings
from context import build_system_prompt
from diagnostic import DiagnosticError, collect, report
from logger import setup_logger
from memory import MemoryStoreError, forget, listing, load, remember, with_memory
from monitor import check_news
from permissions import PermissionDenied, audit, require
from providers import ProviderError, get_provider


def prepare_analysis(path, settings, log):
    """Devolve a pergunta a enviar ao modelo, ou None se não for para enviar."""
    try:
        require(settings, "read_logs", "network_analysis")
    except PermissionDenied as error:
        print(error)
        return None
    if not path:
        print("Uso: /analisar caminho\\do\\pfirewall.log")
        return None
    try:
        summary = summarize(path)
    except AnalysisError as error:
        log.error("%s", error)
        print(f"Erro: {error}")
        return None

    print(f"\nIsto será enviado ao provedor '{settings['ai']['provider']}':\n\n{summary}")
    if settings.get("permissions", {}).get("memory") is True:
        print("\n(As anotações do /memoria, se houver, vão junto.)")
    try:
        reply = input("\nEnviar? (s/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        reply = ""
    if reply not in ("s", "sim"):
        audit("cancelado: envio do resumo do firewall")
        print("Cancelado. Nada foi enviado.")
        return None
    audit("autorizado: envio do resumo do firewall")
    return build_question(summary)


HELP = """
O QUE VOCÊ PODE FAZER

/diagnostico
    Verifica firewall, antivírus, controle remoto e rede.
    Só consulta, não muda nada e não envia o resultado à IA.

/analisar logs\\pfirewall.log
    Resume o que o firewall barrou. Mostra o resumo antes e só
    envia à IA se você responder s. O arquivo precisa ser copiado
    antes (o modo de copiar está no README).

/novidades
    Mostra o que apareceu de novo no log do firewall desde a última vez.
    Não envia nada à IA.

/lembrar texto
    Guarda uma anotação para as próximas conversas. As anotações são enviadas
    à IA junto com cada pergunta, então não guarde senhas.

/memoria
    Mostra o que está guardado. Para apagar: /esquecer número

/ajuda
    Mostra esta lista.

sair
    Fecha o programa.

Você também pode escrever uma pergunta normal. O que você escrever é enviado à IA,
então não digite senhas.
"""


def run_diagnostic(settings, log):
    """Mostra a verificação na tela. Nada é enviado ao provedor de IA."""
    try:
        require(settings, "system_diagnostics")
    except PermissionDenied as error:
        print(error)
        return
    audit("executado: diagnóstico do computador")
    print("\nVerificando, aguarde...")
    try:
        print("\n" + report(collect()))
    except DiagnosticError as error:
        log.error("%s", error)
        print(f"Erro: {error}")


def run_news(settings, log):
    """Mostra o que há de novo no log. Nada é enviado ao provedor de IA."""
    try:
        require(settings, "read_logs", "network_analysis")
    except PermissionDenied as error:
        print(error)
        return
    audit("executado: novidades do firewall")
    try:
        print("\n" + check_news())
    except (AnalysisError, OSError) as error:
        log.error("%s", error)
        print(f"Erro: {error}")


def run_memory(command, argument, settings, log):
    """Trata /lembrar, /esquecer e /memoria."""
    try:
        if command == "/lembrar":
            remember(settings, argument)
            print("Anotado.")
        elif command == "/esquecer":
            forget(settings, argument.strip())
            print("Apagado. Reabra o Bolívar para tirar também da conversa atual.")
        else:
            print(listing(load()))
    except (MemoryStoreError, PermissionDenied) as error:
        log.error("%s", error)
        print(error)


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

    bot = settings["bot"]
    log.info("Iniciado v%s com %s", bot["version"], settings["ai"]["model"])
    print(f"{bot['name']} v{bot['version']} (digite /ajuda para ver o que fazer, ou 'sair' para encerrar)")

    # O histórico fica só na memória e o conteúdo da conversa não vai para o log.
    messages = [{"role": "system", "content": build_system_prompt(settings)}]
    while True:
        try:
            text = input("\nVocê: ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if text.lower() in ("sair", "exit"):
            break
        if not text:
            continue
        command, _, argument = text.partition(" ")
        if command.lower() in ("/lembrar", "/esquecer", "/memoria", "/memória"):
            run_memory(command.lower(), argument, settings, log)
            continue
        if command.lower() == "/novidades":
            run_news(settings, log)
            continue
        if command.lower() == "/ajuda":
            print(HELP)
            continue
        if command.lower() in ("/diagnostico", "/diagnóstico"):
            run_diagnostic(settings, log)
            continue
        if command.lower() == "/analisar":
            text = prepare_analysis(argument.strip().strip("\"'"), settings, log)
            if text is None:
                continue

        messages.append({"role": "user", "content": text})
        try:
            answer = ask(with_memory(messages, settings), settings["ai"])
        except (ProviderError, MemoryStoreError) as error:
            messages.pop()
            log.error("%s", error)
            print(f"Erro: {error}")
            continue
        messages.append({"role": "assistant", "content": answer})
        print(f"\nBolívar: {answer}")

    log.info("Encerrado")
    return 0


if __name__ == "__main__":
    sys.exit(main())
