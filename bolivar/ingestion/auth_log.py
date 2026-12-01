"""Leitor do auth.log do SSH.

O log é entrada NÃO CONFIÁVEL: quem tenta entrar escolhe o nome de usuário, e
esse texto vai parar dentro do arquivo. Por isso o leitor só aceita formatos
exatos, confere o IP e nunca interpreta o conteúdo como instrução.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_LINE_CHARS = 4096
MAX_REPEATS = 1000

MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

# Formato tradicional: "Nov 28 08:15:02 servidor processo[123]: mensagem"
SYSLOG_LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"\S+ (?P<process>[^\s\[:]+)(?:\[\d+\])?: (?P<message>.*)$")
# Formato novo: "2026-11-28T08:15:02.123456+00:00 servidor processo[123]: mensagem"
ISO_LINE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}T\S+) "
    r"\S+ (?P<process>[^\s\[:]+)(?:\[\d+\])?: (?P<message>.*)$")
# O OpenSSH recente usa o nome "sshd-session".
SSH_PROCESSES = {"sshd", "sshd-session"}

# O usuário é capturado de forma "gulosa" (.*): assim vale o ÚLTIMO " from IP port",
# que é o escrito pelo servidor, e não um falso colocado dentro do nome de usuário.
ATTEMPT = re.compile(
    r"^(?P<result>Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) "
    r"for (?P<invalid>invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$")
# O rsyslog junta linhas iguais em uma só.
REPEATED = re.compile(r"^message repeated (?P<count>\d+) times: \[ (?P<message>.*)\]$")


class IngestionError(Exception):
    """O arquivo não pôde ser lido."""


@dataclass(frozen=True)
class AuthEvent:
    """Uma tentativa de login."""

    timestamp: datetime
    success: bool
    user: str
    ip: str
    invalid_user: bool
    line_number: int
    raw: str


@dataclass(frozen=True)
class ParseResult:
    events: list[AuthEvent]
    total_lines: int
    other_lines: int       # válidas, mas não são tentativas de login
    unreadable_lines: int  # fora de qualquer formato conhecido


def _timestamp(match: re.Match[str], year: int) -> datetime:
    if "stamp" in match.groupdict():
        stamp = datetime.fromisoformat(match["stamp"])
        if stamp.tzinfo:  # tudo vira UTC sem fuso, para dar para comparar
            stamp = stamp.astimezone(UTC).replace(tzinfo=None)
        return stamp
    hour, minute, second = (int(part) for part in match["time"].split(":"))
    return datetime(year, MONTHS[match["month"]], int(match["day"]), hour, minute, second)


def _attempts(message: str) -> tuple[re.Match[str] | None, int]:
    """Devolve a tentativa de login da mensagem e quantas vezes ela ocorreu."""
    count = 1
    repeated = REPEATED.match(message)
    if repeated:
        count = min(int(repeated["count"]), MAX_REPEATS)
        message = repeated["message"]
    return ATTEMPT.match(message), count


def parse_lines(lines: list[str], year: int) -> ParseResult:
    """Transforma linhas de log em eventos, em ordem de horário.

    O formato tradicional não tem ano; 'year' é o ano da primeira linha.
    """
    events: list[AuthEvent] = []
    other = unreadable = 0
    previous: datetime | None = None

    for number, line in enumerate(lines, 1):
        line = line.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        match = None
        if len(line) <= MAX_LINE_CHARS:
            match = SYSLOG_LINE.match(line) or ISO_LINE.match(line)
        if not match:
            unreadable += 1
            continue
        try:
            stamp = _timestamp(match, year)
            # Virada de ano (de dezembro para janeiro) no formato sem ano.
            if "month" in match.groupdict() and previous and previous - stamp > timedelta(days=180):
                year += 1
                stamp = _timestamp(match, year)
        except (ValueError, KeyError):
            unreadable += 1
            continue
        previous = stamp

        attempt, count = (None, 0)
        if match["process"] in SSH_PROCESSES:
            attempt, count = _attempts(match["message"])
        if not attempt:
            other += 1
            continue
        try:
            ip = str(ipaddress.ip_address(attempt["ip"]))
        except ValueError:
            unreadable += 1
            continue
        event = AuthEvent(
            timestamp=stamp,
            success=attempt["result"] == "Accepted",
            user=attempt["user"],
            ip=ip,
            invalid_user=bool(attempt["invalid"]),
            line_number=number,
            raw=line,
        )
        events.extend([event] * count)

    events.sort(key=lambda item: item.timestamp)  # estável: empates mantêm a ordem
    return ParseResult(events, len(lines), other, unreadable)


def parse_auth_log(path: Path, year: int | None = None) -> ParseResult:
    """Lê o arquivo, com limite de tamanho, e devolve os eventos."""
    try:
        if not path.is_file():
            raise IngestionError(f"Arquivo não encontrado: {path}")
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise IngestionError(f"Não consegui ler o arquivo: {error}") from error
    if len(data) > MAX_FILE_BYTES:
        raise IngestionError("Arquivo grande demais (máximo de 50 MB)")
    # Só "\n" separa linhas. splitlines() aceitaria outros caracteres, que um
    # atacante poderia usar no nome de usuário para forjar uma linha inteira.
    lines = data.decode("utf-8-sig", errors="replace").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return parse_lines(lines, year or datetime.now().year)
