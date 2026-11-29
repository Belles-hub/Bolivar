"""Compara o log do firewall com o que já foi visto antes. Tudo fica no PC.

Não é vigilância em tempo real: só olha a última cópia do log quando você pede.
"""

import json

from analyzer import KINDS, PORT_NAMES, _kind, _read_entries
from config import ROOT

LOG_FILE = ROOT / "logs" / "pfirewall.log"
STATE_FILE = ROOT / "logs" / "referencia.json"
TOP = 10


def _load(state_file):
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return set(data["ports"]), set(data["sources"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def check_news(log_file=LOG_FILE, state_file=STATE_FILE):
    """Devolve um texto com o que apareceu de novo e atualiza a referência."""
    entries, _ = _read_entries(log_file)
    blocked = [e for e in entries if e["action"] == "DROP"]
    ports = {f"{e['protocol']} {e['port']}" for e in blocked}
    neighbors = {str(e["source"]) for e in blocked if e["same_network"]}
    sources = {
        str(e["source"]): "rede-local" if str(e["source"]) in neighbors else _kind(e["source"])
        for e in blocked
    }

    previous = _load(state_file)
    known_ports, known_sources = previous or (set(), set())
    state_file.parent.mkdir(exist_ok=True)
    state_file.write_text(
        json.dumps({"ports": sorted(known_ports | ports),
                    "sources": sorted(known_sources | set(sources))}),
        encoding="utf-8",
    )

    lines = ["O QUE MUDOU", ""]
    if previous is None:
        lines.append("[OK]      Primeira vez: guardei o que existe hoje como referência.")
        lines.append("Da próxima vez, mostro só o que for novo.")
        return "\n".join(lines)

    new_ports = sorted(ports - known_ports)
    for item in new_ports[:TOP]:
        protocol, port = item.split()
        name = PORT_NAMES.get(int(port) if port.isdigit() else None, "uso não identificado")
        number = "sem porta" if port == "-" else f"porta {port}"
        lines.append(f"[ATENÇÃO] Novo destino barrado: {name} [{number}, {protocol}]")
    if len(new_ports) > TOP:
        lines.append(f"[ATENÇÃO] E mais {len(new_ports) - TOP} destino(s) novo(s).")

    new_sources = set(sources) - known_sources
    for kind, label in KINDS.items():
        count = sum(1 for source in new_sources if sources[source] == kind)
        if count:
            mark = "[ATENÇÃO]" if kind == "externo" else "[OK]     "
            lines.append(f"{mark} Origens novas do tipo '{label}': {count}")

    if not new_ports and not new_sources:
        lines.append("[OK]      Nada novo em relação ao que já foi visto.")
    lines += ["", "Novo não quer dizer perigoso: um aparelho ou programa novo também aparece aqui."]
    return "\n".join(lines)
