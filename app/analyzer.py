"""Resume o log do Firewall do Windows (pfirewall.log), sem alterar nada.

Só contagens saem daqui: os IPs viram apelidos e todo campo é validado, para
que texto estranho dentro do arquivo não chegue ao modelo.
"""

import ipaddress
from collections import Counter
from pathlib import Path

MAX_BYTES = 50 * 1024 * 1024
TOP = 10
ACTIONS = {"ALLOW", "DROP"}
PROTOCOLS = {"TCP", "UDP", "ICMP"}
DIRECTIONS = {"RECEIVE": "entrada", "SEND": "saída"}
# Nome em linguagem simples das portas mais comuns.
PORT_NAMES = {
    22: "acesso remoto por comandos (SSH)",
    23: "acesso remoto antigo e inseguro (Telnet)",
    80: "páginas da internet",
    135: "serviços internos do Windows",
    137: "nomes de computadores na rede",
    138: "avisos entre computadores na rede",
    139: "compartilhamento de arquivos",
    443: "páginas seguras da internet",
    445: "compartilhamento de arquivos",
    1900: "descoberta de aparelhos na rede",
    3306: "banco de dados MySQL",
    3389: "controle remoto da tela (Área de Trabalho Remota)",
    5353: "descoberta de aparelhos na rede",
    5355: "nomes de computadores na rede",
    5432: "banco de dados PostgreSQL",
}
KINDS = {
    "rede-local": "Aparelho da sua rede",
    "multicast": "Aviso em grupo",
    "externo": "Endereço de fora (internet)",
}
LOCAL_NETWORKS = [
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                    "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")
]


class AnalysisError(Exception):
    """O arquivo não pôde ser lido ou não é um log de firewall."""


def _read_entries(path):
    """Devolve (entradas válidas, quantidade de linhas ignoradas)."""
    path = Path(path)
    try:
        if not path.is_file():
            raise AnalysisError(f"Arquivo não encontrado: {path}")
        if path.stat().st_size > MAX_BYTES:
            raise AnalysisError("Arquivo grande demais (máximo de 50 MB)")
        lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError as error:
        raise AnalysisError(f"Não consegui ler o arquivo: {error}")

    fields, entries, ignored = None, [], 0
    for line in lines:
        if line.startswith("#Fields:"):
            fields = line.split()[1:]
            continue
        if not line.strip() or line.startswith("#"):
            continue
        values = line.split()
        entry = dict(zip(fields or [], values))
        try:
            action = entry["action"]
            protocol = entry["protocol"]
            if action not in ACTIONS:
                raise ValueError
            source = ipaddress.ip_address(entry["src-ip"].split("%")[0])
            port = entry.get("dst-port", "-")
            if port != "-":
                port = int(port)
                if not 0 <= port <= 65535:
                    raise ValueError
        except (KeyError, ValueError):
            ignored += 1
            continue
        entries.append({
            "when": f"{entry.get('date', '')} {entry.get('time', '')}",
            "action": action,
            "protocol": protocol if protocol in PROTOCOLS else "outro",
            "source": source,
            "same_network": _only_same_network(entry.get("dst-ip", "")),
            "port": port,
            "direction": DIRECTIONS.get(entry.get("path"), "não informada"),
        })

    if fields is None:
        raise AnalysisError("Não parece um log do Firewall do Windows (falta '#Fields:')")
    if not entries and not ignored:
        raise AnalysisError(
            "O log ainda está vazio: nenhuma conexão foi anotada. "
            "Use o PC por algumas horas, copie o arquivo de novo e repita."
        )
    if not entries:
        raise AnalysisError("Nenhum registro válido no arquivo")
    return entries, ignored


# Destinos que o roteador não repassa: quem envia para eles está na mesma rede.
SAME_NETWORK_ONLY = [ipaddress.ip_network(n) for n in ("224.0.0.0/24", "ff02::/16")]


def _only_same_network(destination):
    try:
        address = ipaddress.ip_address(destination.split("%")[0])
    except ValueError:
        return False
    return any(address in network for network in SAME_NETWORK_ONLY)


def _kind(address):
    if any(address in network for network in LOCAL_NETWORKS):
        return "rede-local"
    if address.is_multicast:
        return "multicast"
    return "externo"


def _is_timestamp(text):
    return len(text) == 19 and all(c.isdigit() or c in "-: " for c in text)


def _friendly_time(text):
    """De 2026-11-26 14:03:10 para 26/11/2026 14:03."""
    return f"{text[8:10]}/{text[5:7]}/{text[:4]} {text[11:16]}"


def _times(count):
    return "1 vez" if count == 1 else f"{count} vezes"


def summarize(path):
    """Monta o resumo em linguagem simples, já com os IPs mascarados."""
    entries, ignored = _read_entries(path)
    blocked = [e for e in entries if e["action"] == "DROP"]

    lines = ["RESUMO DO FIREWALL"]
    times = sorted(e["when"] for e in entries if _is_timestamp(e["when"]))
    if times:
        lines.append(f"Período: de {_friendly_time(times[0])} até {_friendly_time(times[-1])}")
    lines.append(f"Conexões barradas: {len(blocked)}")
    lines.append(f"Conexões liberadas: {len(entries) - len(blocked)}")
    if ignored:
        lines.append(f"Linhas que não consegui ler: {ignored}")
    if not blocked:
        lines.append("Nenhuma conexão barrada neste registro.")
        return "\n".join(lines)

    directions = Counter(e["direction"] for e in blocked)
    labels = {
        "entrada": "tentando entrar no seu PC",
        "saída": "tentando sair do seu PC",
        "não informada": "sem direção informada",
    }
    lines += ["", "PARA ONDE IAM AS CONEXÕES BARRADAS"]
    ports = Counter((e["protocol"], e["port"]) for e in blocked)
    for (protocol, port), count in ports.most_common(TOP):
        name = PORT_NAMES.get(port, "uso não identificado")
        number = "sem porta" if port == "-" else f"porta {port}"
        lines.append(f"- {name} [{number}, {protocol}]: {_times(count)}")
    if len(ports) > TOP:
        lines.append(f"- e mais {len(ports) - TOP} destino(s) menos frequente(s)")

    lines += ["", "DIREÇÃO"]
    lines += [f"- {labels[key]}: {count}" for key, count in directions.most_common()]

    lines += ["", "DE ONDE VIERAM (endereços escondidos)"]
    sources = Counter(e["source"] for e in blocked)
    neighbors = {e["source"] for e in blocked if e["same_network"]}
    for number, (source, count) in enumerate(sources.most_common(TOP), 1):
        kind = "rede-local" if source in neighbors else _kind(source)
        distinct = len({e["port"] for e in blocked if e["source"] == source})
        lines.append(
            f"- {KINDS[kind]} nº {number}: barrado {_times(count)}, "
            f"em {distinct} porta(s) diferente(s)"
        )
    if len(sources) > TOP:
        lines.append(f"- e mais {len(sources) - TOP} origem(ns) menos frequente(s)")
    return "\n".join(lines)


def build_question(summary):
    return (
        "Analise este resumo do firewall do meu PC com Windows. Quem vai ler não entende "
        "de informática: use palavras do dia a dia, frases curtas, sem siglas sem explicação "
        "e sem formatação Markdown. Responda exatamente nestes quatro blocos:\n"
        "SITUAÇÃO: TUDO NORMAL, ATENÇÃO ou NÃO DÁ PARA SABER.\n"
        "O QUE ACONTECEU: até 2 frases.\n"
        "O QUE FAZER: até 3 passos numerados e seguros, ou 'nada por enquanto'.\n"
        "CERTEZA: baixa, média ou alta, com o motivo em uma frase.\n"
        "Lembre que conexão barrada significa que o firewall impediu a passagem. "
        "Não afirme nada que o resumo não mostre.\n\n"
        f"{summary}"
    )
