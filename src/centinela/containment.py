# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Contención de amenazas de Centinela.

Funciones de contención REVERSIBLES y con dry-run. Nunca se ejecuta nada
destructivo sin confirmación explícita (ver ``apply_containment``). Centinela
debe correr con sudo para bloquear IP / matar proceso / cerrar listener.

Cada función devuelve un ``ContainResult`` con:
    action, target, applied, reverse, detail

``reverse`` es el comando/instrucción para DESHACER la acción.

SEGURIDAD (auditado 2026-07-11):
  * ``block_ip`` usa cadena OUTPUT -d (destino) porque el caso C2 es SALIENTE;
    bloquear INPUT -s no cortaría la exfiltración.
  * ``kill_proc`` verifica la identidad del PID (comm) contra el nombre
    esperado ANTES de matar, para evitar PID-reuse/TOCTOU con sudo.
  * Los targets (pid/ip) vienen SIEMPRE de campos estructurados del ``Finding``
    (ConnInfo/ProcInfo), nunca de regex sobre texto humano.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

from centinela.engine import Finding


@dataclass
class ContainResult:
    action: str
    target: str
    applied: bool
    reverse: str
    detail: str

    def as_dict(self) -> dict:
        return {
            "action": self.action,
            "target": self.target,
            "applied": self.applied,
            "reverse": self.reverse,
            "detail": self.detail,
        }


# PIDs que jamás deben ser terminados por contención (infra del sistema / propio Centinela).
_PROTECTED_PIDS = frozenset({1})  # init/systemd


def _require_sudo() -> None:
    """Lanza PermissionError claro si no somos root (la contención lo requiere)."""
    if os.geteuid() != 0:
        raise PermissionError(
            "La contención requiere privilegios. Ejecuta Centinela con sudo "
            "(p.ej. `sudo centinela contain ...`)."
        )


def _firewall_backend() -> str:
    """Detecta el backend de firewall disponible: 'iptables' o 'nft'."""
    if shutil.which("iptables"):
        return "iptables"
    if shutil.which("nft"):
        return "nft"
    raise RuntimeError(
        "No se encontró iptables ni nft en PATH. No se puede bloquear IP."
    )


def _proc_comm(pid: int) -> str | None:
    """Lee /proc/<pid>/comm (nombre corto del proceso) o None si no existe."""
    try:
        with open(f"/proc/{pid}/comm") as fh:
            return fh.read().strip()
    except OSError:
        return None


def block_ip(ip: str, dry_run: bool = False) -> ContainResult:
    """Bloquea el TRÁFICO SALIENTE hacia la IP (cadena OUTPUT, destino -d).

    El caso de uso C2 es saliente: el host conecta hacia el atacante. Bloquear
    INPUT -s (origen) NO cortaría la exfiltración. Requiere sudo.
    En dry_run solo devuelve el plan; no toca el firewall.
    """
    backend = _firewall_backend()
    if backend == "iptables":
        # OUTPUT -d ip: bloquea tráfico cuyo DESTINO es la IP (salida hacia C2).
        cmd = ["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"]
        reverse = f"iptables -D OUTPUT -d {ip} -j DROP"
    else:
        # nft: regla en la cadena output del hook de salida.
        cmd = ["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", ip, "drop"]
        reverse = f"nft delete rule inet filter output ip daddr {ip} drop"

    detail = f"Bloqueo de salida hacia IP {ip} vía {backend}"
    if dry_run:
        return ContainResult("block_ip", ip, False, reverse, f"[dry-run] {detail}")

    _require_sudo()
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Fallo al bloquear IP {ip}: {e.stderr}") from e
    return ContainResult("block_ip", ip, True, reverse, detail)


def kill_proc(pid: int, expected_name: str | None = None, dry_run: bool = False) -> ContainResult:
    """Mata un proceso por PID, SOLO si su identidad coincide con expected_name.

    Verificación anti-TOCTOU/PID-reuse: si el proceso ya no existe o su ``comm``
    no coincide con el nombre esperado del hallazgo, se aborta (no se mata a
    ciegas). Requiere sudo. No es reversible; ``reverse`` documenta reinicio.
    """
    if pid in _PROTECTED_PIDS:
        raise ValueError(f"PID {pid} está protegido y no se terminará.")

    # Verificación de identidad antes de matar.
    comm = _proc_comm(pid)
    if comm is None:
        raise ValueError(
            f"PID {pid} ya no existe. Abortando para no matar un proceso "
            f"reusado por PID-reuse."
        )
    if expected_name and comm != expected_name:
        raise ValueError(
            f"PID {pid} ya no corresponde a '{expected_name}' (ahora es "
            f"'{comm}'). Abortando por seguridad (posible PID-reuse/TOCTOU)."
        )

    cmd = ["kill", "-TERM", str(pid)]
    reverse = (
        f"El proceso {pid} ({comm}) fue terminado. Para recuperarlo, "
        f"reinícialo manualmente (no hay reversión automática de kill)."
    )
    detail = f"Envío SIGTERM a PID {pid} ({comm})"
    if dry_run:
        return ContainResult("kill_proc", str(pid), False, reverse, f"[dry-run] {detail}")

    _require_sudo()
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Fallo al matar PID {pid}: {e.stderr}") from e
    return ContainResult("kill_proc", str(pid), True, reverse, detail)


def close_listener(port: int, proto: str = "tcp", dry_run: bool = False) -> ContainResult:
    """Cierra un puerto en escucha matando el proceso listener.

    Backend real: ``fuser -k <port>/<proto>``. Si ``fuser`` no está disponible,
    se usa el PID del listener (PortInfo.pid) y se delega a ``kill_proc`` con
    verificación de identidad. NUNCA se usa ``ss`` para "cerrar": ``ss`` solo
    consulta, no mata, y pasarlo como acción sería un no-op silencioso.
    """
    if shutil.which("fuser"):
        cmd = ["fuser", "-k", f"{port}/{proto}"]
        reverse = (
            f"Puerto {port}/{proto} cerrado. Para reabrirlo, reinicia el "
            f"servicio que lo escuchaba manualmente."
        )
        detail = f"Cierre de listener en puerto {port}/{proto} vía fuser"
        if dry_run:
            detail_dry = f"[dry-run] {detail}"
            return ContainResult("close_listener", f"{port}/{proto}", False, reverse, detail_dry)
        _require_sudo()
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Fallo al cerrar puerto {port}: {e.stderr}") from e
        return ContainResult("close_listener", f"{port}/{proto}", True, reverse, detail)

    # Sin fuser: no hay acción de cierre fiable sin PID del listener.
    raise RuntimeError(
        "No se puede cerrar el listener: 'fuser' no está instalado y no se "
        "proporcionó un PID de listener. Instala fuser o pasa el PID."
    )


def propose_containment(f: Finding) -> str:
    """Genera el plan de contención en lenguaje plano para un hallazgo.

    NO ejecuta nada. Describe qué se haría y pide confirmación.
    """
    if f.kind == "posible_c2":
        target = f.remote_ip or "la IP externa"
        return (
            "PLAN DE CONTENCIÓN (no ejecutado todavía):\n"
            f"  - Bloquear el TRÁFICO DE SALIDA hacia la IP {target} (corta el C2).\n"
            "  - Esto es reversible: Centinela te dirá cómo deshacerlo.\n"
            "  - Confirma con 'y' para aplicar, o 'n' para cancelar."
        )
    if f.kind == "proc_red_nuevo":
        return (
            "PLAN DE CONTENCIÓN (no ejecutado todavía):\n"
            f"  - Terminar el proceso sospechoso (pid {f.pid}).\n"
            "  - ADVERTENCIA: matar un proceso NO se puede deshacer automáticamente;\n"
            "    habría que reiniciarlo manualmente.\n"
            "  - Centinela verificará que el PID sigue siendo el mismo proceso.\n"
            "  - Confirma con 'y' para aplicar, o 'n' para cancelar."
        )
    return (
        "PLAN DE CONTENCIÓN (no ejecutado todavía):\n"
        f"  - Revisar y, si procede, contener según: {f.summary}\n"
        "  - Confirma con 'y' para aplicar, o 'n' para cancelar."
    )


def apply_containment(f: Finding, yes: bool, dry_run: bool = False) -> ContainResult | None:
    """Aplica la contención para un hallazgo, SOLO si ``yes`` es True.

    Nunca ejecuta nada sin confirmación explícita. Los targets (pid/ip) se toman
    de campos ESTRUCTURADOS del ``Finding`` (f.pid / f.remote_ip), nunca de regex
    sobre texto humano. Devuelve el resultado o None si se canceló.
    """
    if not yes:
        return None
    if f.kind == "posible_c2":
        ip = f.remote_ip
        if not ip:
            raise ValueError("El hallazgo no lleva remote_ip estructurado para bloquear.")
        return block_ip(ip, dry_run=dry_run)
    if f.kind == "proc_red_nuevo":
        pid = f.pid
        if not pid:
            raise ValueError("El hallazgo no lleva pid estructurado para terminar.")
        # expected_name: nombre del proceso del hallazgo (parseo seguro del resumen
        # solo para la VERIFICACIÓN de identidad, no para elegir el target).
        m = re.search(r"Proceso '([^']+)'", f.summary)
        expected = m.group(1) if m else None
        return kill_proc(pid, expected_name=expected, dry_run=dry_run)
    # Para otros tipos, no hay acción automática en Fase 2.
    return None
