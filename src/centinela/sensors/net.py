# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Sensor de red de Centinela.

Recolecta puertos en escucha y conexiones de red activas parseando la
salida de ``ss`` (iproute2). No requiere root para ejecutar ``ss``, pero
sin privilegios la columna ``Process`` puede venir vacía; en ese caso los
campos ``pid``/``process`` se devuelven como ``None`` sin fallar (y el
store guarda ``proc=NULL``). Para la atribución de procesos de conexiones
de OTROS usuarios, ``watch`` debe correr con ``CAP_SYS_PTRACE`` (ver
``data/centinela-watch.service``); si falta, el sensor lo advierte UNA vez
por proceso (fail-visible, no silencio).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import subprocess
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class PortInfo:
    port: int
    proto: str
    addr: str
    pid: int | None
    process: str | None


@dataclass
class ConnInfo:
    pid: int | None
    process: str | None
    local_addr: str
    remote_addr: str
    remote_ip: str
    remote_port: int | None
    state: str
    direction: str
    is_external: bool


# --- helpers internos -------------------------------------------------------

_PID_RE = re.compile(r"pid=(\d+)")
_PROC_RE = re.compile(r'users?:\(\("([^"]+)"')


def _parse_ss_addr(s: str) -> tuple[str, int]:
    """Parsea una dirección ``ip:port`` de ``ss`` (IPv4 o IPv6 en corchetes).

    Formatos de entrada posibles:
      * ``0.0.0.0:22``            -> ("0.0.0.0", 22)
      * ``127.0.0.53%lo:53``      -> ("127.0.0.53%lo", 53)  (con zone-id)
      * ``[::]:22``                -> ("::", 22)
      * ``[::1]:323``             -> ("::1", 323)
      * ``[fe80::1%eth0]:546``    -> ("fe80::1%eth0", 546)

    Devuelve (ip, port). Si no se puede extraer el puerto lanza ValueError.
    """
    s = s.strip()
    if s.startswith("["):
        # IPv6: [addr]:port  (el addr puede contener ':' y opcional %zone)
        rbracket = s.find("]")
        if rbracket == -1:
            raise ValueError(f"Dirección IPv6 mal formada: {s!r}")
        ip = s[1:rbracket]
        rest = s[rbracket + 1:]
        # rest debe empezar por ':' seguido del puerto
        if rest.startswith(":"):
            port_str = rest[1:]
        else:
            port_str = rest
        return ip, int(port_str)
    else:
        # IPv4 o nombre: addr:port  (el puerto es lo que hay tras el último ':')
        if ":" in s:
            ip, _, port_str = s.rpartition(":")
            return ip, int(port_str)
        raise ValueError(f"Dirección sin puerto: {s!r}")


def _is_external_ip(ip_str: str) -> bool:
    """Devuelve True si la IP NO es privada/local (es externa/ruteable)."""
    # Limpia un posible zone-id (%eth0) para clasificar
    bare = ip_str.split("%", 1)[0].strip()
    if bare == "*":
        return False
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        # No es una IP reconocida; lo tratamos como no externa por seguridad.
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _extract_pid_proc(proc_field: str) -> tuple[int | None, str | None]:
    """Extrae (pid, process) de la columna Process de ``ss``.

    Formatos:
      * ``users:(("sshd",pid=1234,fd=3))`` -> (1234, "sshd")
      * ``pid=1234,fd=3``                  -> (1234, None)
      * ``""`` (vacío, sin permisos)        -> (None, None)
    """
    if not proc_field:
        return None, None
    pid_m = _PID_RE.search(proc_field)
    pid = int(pid_m.group(1)) if pid_m else None
    proc_m = _PROC_RE.search(proc_field)
    process = proc_m.group(1) if proc_m else None
    return pid, process


def _attribution_missing(conns: list) -> bool:
    """True si NINGUNA conexión trae pid (ss sin permiso de ver procesos).

    Fail-visible en lugar de silencioso: si el daemon corre sin
    CAP_SYS_PTRACE, todas las conexiones llegan con pid=None y el store se
    llena de proc=NULL (filtros de watch por proceso inútiles). Se advierte
    una vez por proceso en collect_connections.
    """
    return bool(conns) and all(c.pid is None for c in conns)


_WARNED_ATTRIBUTION = False


# --- recolectores -----------------------------------------------------------

def collect_listening_ports() -> list[PortInfo]:
    """Ejecuta ``ss -tulnp`` y parsea los puertos en escucha.

    Maneja ausencia de permisos (Process vacío -> pid/process None).
    """
    try:
        out = subprocess.run(
            ["ss", "-tulnp"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (subprocess.SubprocessError, OSError):
        return []

    lines = out.stdout.splitlines()
    if not lines:
        return []

    results: list[PortInfo] = []
    for line in lines[1:]:  # saltar cabecera
        line = line.rstrip()
        if not line.strip():
            continue
        # Columnas: Netid State Recv-Q Send-Q Local:Port Peer:Port [Process]
        # Usamos split con maxsplit para aislar la columna Process (la última
        # puede contener espacios dentro de users:(("x",pid=..))).
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        # Local Address:Port es parts[4]; Process es el resto unido.
        local_field = parts[4]
        proc_field = " ".join(parts[5:]) if len(parts) > 5 else ""
        try:
            addr, port = _parse_ss_addr(local_field)
        except ValueError:
            continue
        pid, process = _extract_pid_proc(proc_field)
        results.append(
            PortInfo(port=port, proto=proto, addr=addr, pid=pid, process=process)
        )
    return results


def _classify_direction(state: str, is_external: bool, local_port,
                        listening_ports: set) -> str:
    """Heurística de dirección (ver docstring de collect_connections).

    Inbound PRIMERO: si hay un servidor local escuchando en ese puerto, la
    conexión ESTAB a IP externa es ENTRANTE (alguien se conectó a nuestro
    servicio), no salida. Esta rama debe evaluarse antes que la outbound
    genérica, o queda como código muerto (bug hallado en auditoría 2026-07-11:
    el `if` anterior ya consumía todo ESTAB).
    """
    if is_external and state == "ESTAB" and local_port in listening_ports:
        return "inbound"
    if is_external and state in ("ESTAB", "SYN-SENT"):
        return "outbound"
    return "other"


def _parse_connection_line(line: str, listening_ports: set) -> ConnInfo | None:
    """Parsea una línea de `ss` y devuelve un ConnInfo, o None si es inválida.

    Aplica la heurística de dirección vía _classify_direction (inbound antes
    que outbound; ver docstring de collect_connections y bug histórico de
    código muerto 2026-07-11).
    """
    line = line.rstrip()
    if not line.strip():
        return None
    # Columnas: Netid State Recv-Q Send-Q Local:Port Peer:Port [Process]
    parts = line.split()
    if len(parts) < 6:
        return None
    state = parts[1]
    local_field = parts[4]
    peer_field = parts[5]
    proc_field = " ".join(parts[6:]) if len(parts) > 6 else ""
    if not state or state == "State":
        return None
    try:
        local_addr, local_port = _parse_ss_addr(local_field)
    except ValueError:
        return None
    try:
        remote_addr, remote_port = _parse_ss_addr(peer_field)
    except ValueError:
        return None
    pid, process = _extract_pid_proc(proc_field)
    remote_ip = remote_addr.split("%", 1)[0]
    is_external = _is_external_ip(remote_ip)
    direction = _classify_direction(state, is_external, local_port, listening_ports)
    return ConnInfo(
        pid=pid, process=process,
        local_addr=local_addr, remote_addr=remote_addr,
        remote_ip=remote_ip, remote_port=remote_port,
        state=state, direction=direction, is_external=is_external,
    )


def collect_connections() -> list[ConnInfo]:
    """Ejecuta ``ss -tunp`` y clasifica cada conexión con estado.

    Determina remote_ip, remote_port, is_external y direction:
      * outbound: is_external y state in (ESTAB, SYN-SENT)
      * inbound:  is_external y ESTAB y el puerto local está en listening
      * other:    en cualquier otro caso

    LIMITACIÓN CONOCIDA (revisión auditor externo 2026-07-11):
    ``ss`` reporta estado y extremos pero NO quién inició la conexión.
    ``direction`` es una HEURÍSTICA direccional, no una verdad. La heurística
    clasifica como "inbound" cuando el puerto LOCAL está en listening_ports
    (alguien se conectó a nuestro servicio); en caso contrario no puede saber
    el iniciador y lo trata como "outbound"/"other". No presentar ``direction``
    como exacto en la UI. Mejora futura: cruzar con ``conntrack -L`` para deducir
    el iniciador real en los casos no resueltos.
    """
    try:
        out = subprocess.run(
            ["ss", "-tunp"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (subprocess.SubprocessError, OSError):
        return []

    lines = out.stdout.splitlines()
    if not lines:
        return []

    # Set de puertos locales en escucha para detectar inbound.
    # NOTA: ``ss`` no dice quién inició la conexión; la heurística de
    # ``direction`` es aproximada (ver docstring de collect_connections).
    listening_ports = {
        p.port for p in collect_listening_ports()
    }

    results: list[ConnInfo] = []
    for line in lines[1:]:
        c = _parse_connection_line(line, listening_ports)
        if c:
            results.append(c)

    # Fail-visible: sin CAP_SYS_PTRACE el store se llena de proc=NULL y los
    # filtros de watch por proceso no funcionan. Aviso UNA vez por proceso.
    global _WARNED_ATTRIBUTION
    if _attribution_missing(results) and not _WARNED_ATTRIBUTION:
        _WARNED_ATTRIBUTION = True
        logger.warning(
            "ss no reporta el proceso de ninguna conexión (store con "
            "proc=NULL). watch necesita CAP_SYS_PTRACE — ver "
            "data/centinela-watch.service."
        )
    return results
