"""Verifica itens básicos de segurança do Windows, só consultando.

O script abaixo é fixo: nada digitado pelo usuário ou pela IA entra nele, e ele
não altera o computador. O resultado fica no PC e não é enviado a ninguém.
"""

import json
import os
import subprocess

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = @{}
try { $r.firewall = @(Get-NetFirewallProfile | ForEach-Object {
    @{ name = [string]$_.Name; enabled = [string]$_.Enabled; logBlocked = [string]$_.LogBlocked } }) } catch {}
try { $r.antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
    ForEach-Object { @{ name = $_.displayName; state = [int]$_.productState } }) } catch {}
try { $r.rdpDenied = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections } catch {}
try { $r.networks = @(Get-NetConnectionProfile | ForEach-Object { [string]$_.NetworkCategory }) } catch {}
try { $r.databases = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'mysql|postgres|mariadb' } |
    ForEach-Object { @{ name = $_.Name; state = $_.State } }) } catch {}
$r | ConvertTo-Json -Depth 4 -Compress
"""


class DiagnosticError(Exception):
    """Não foi possível consultar o Windows."""


def collect():
    """Roda as consultas e devolve os dados brutos."""
    powershell = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
    )
    try:
        result = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
            capture_output=True, encoding="utf-8-sig", errors="replace", timeout=60,
        )
        return json.loads(result.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        raise DiagnosticError(f"Não consegui consultar o Windows: {error}")


def _antivirus_flags(state):
    """(ligado, atualizado). O código do Windows não é documentado oficialmente."""
    return (state >> 12) & 0xF == 1, state & 0xF0 == 0


def report(data):
    """Transforma os dados em um texto simples. Sem dado, nunca diz que está OK."""
    ok, warn, unknown = "[OK]     ", "[ATENÇÃO]", "[NÃO SEI]"
    lines = ["VERIFICAÇÃO DO SEU COMPUTADOR", ""]

    profiles = data.get("firewall")
    if not profiles:
        lines.append(f"{unknown} Firewall: não consegui verificar.")
    elif all(p["enabled"] == "True" for p in profiles):
        lines.append(f"{ok} Firewall do Windows ligado.")
    else:
        lines.append(f"{warn} Firewall do Windows desligado em algum tipo de rede. "
                     "Confira em Segurança do Windows (outro programa pode estar no lugar dele).")

    products = data.get("antivirus")
    active = [(p["name"], _antivirus_flags(p["state"])[1])
              for p in products or [] if _antivirus_flags(p["state"])[0]]
    if products is None:
        lines.append(f"{unknown} Antivírus: não consegui verificar.")
    elif not active:
        lines.append(f"{warn} Nenhum antivírus aparece ligado. Abra seu antivírus e confira.")
    else:
        for name, updated in active:
            if updated:
                lines.append(f"{ok} Antivírus ligado e atualizado: {name}.")
            else:
                lines.append(f"{warn} Antivírus {name} ligado, mas desatualizado. Atualize.")

    denied = data.get("rdpDenied")
    if denied == 1:
        lines.append(f"{ok} Controle remoto da tela (Área de Trabalho Remota) desligado.")
    elif denied == 0:
        lines.append(f"{warn} Controle remoto da tela ligado. Se você não usa, desligue.")
    else:
        lines.append(f"{unknown} Controle remoto da tela: não consegui verificar.")

    networks = data.get("networks")
    if not networks:
        lines.append(f"{unknown} Tipo de rede: não consegui verificar.")
    elif all(n == "Public" for n in networks):
        lines.append(f"{ok} Rede marcada como pública (a opção mais protegida).")
    else:
        lines.append(f"{ok} Há rede marcada como particular ou de trabalho. "
                     "Isso só é adequado em uma rede em que você confia.")

    if profiles:
        if all(p["logBlocked"] == "True" for p in profiles):
            lines.append(f"{ok} O firewall está anotando o que bloqueia.")
        else:
            lines.append(f"{warn} O firewall não está anotando os bloqueios, "
                         "então o /analisar não terá dados.")

    for service in data.get("databases") or []:
        if service["state"] == "Running":
            lines.append(f"{warn} Banco de dados {service['name']} ligado. Se você não usa, "
                         "pode deixá-lo desligado.")

    lines += ["", "Isto não procura vírus e não garante que o computador está seguro."]
    return "\n".join(lines)
