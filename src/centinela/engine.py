"""Motor de decisión de Centinela.

Define la dataclass compartida ``Finding`` y la función ``evaluate()`` que
aplica las reglas de detección (R1-R3) sobre las conexiones y procesos
recolectados por los sensores.

Los dataclasses ``ConnInfo`` / ``ProcInfo`` / ``PortInfo`` viven en sus
sensores respectivos (``sensors/net.py`` y ``sensors/proc.py``); aquí se
importan para no duplicar contratos.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .baseline import is_active as baseline_is_active
from .sensors.net import ConnInfo
from .sensors.proc import ProcInfo


@dataclass
class Finding:
    """Un hallazgo de seguridad producido por el motor de decisión.

    Campos estructurados de contención (pid/remote_ip): se rellenan desde
    ConnInfo/ProcInfo en evaluate(), NO se re-parsean del texto humano. Esto
    evita matar/bloquear el objetivo equivocado por un parseo frágil.
    """

    ts: float
    severity: str  # 'info' | 'low' | 'medium' | 'high'
    kind: str
    summary: str
    detail: str
    raw: str = field(default="")
    pid: int | None = field(default=None)       # PID estructurado (para kill)
    remote_ip: str | None = field(default=None)  # IP estructurada (para block)

    def as_dict(self) -> dict:
        """Serializa el hallazgo a un dict (útil para --json)."""
        return {
            "ts": self.ts,
            "severity": self.severity,
            "kind": self.kind,
            "summary": self.summary,
            "detail": self.detail,
            "raw": self.raw,
            "pid": self.pid,
            "remote_ip": self.remote_ip,
        }


def evaluate(
    conns: list[ConnInfo],
    procs: list[ProcInfo],
    baseline: dict | None = None,
    iocs: dict | None = None,
) -> list[Finding]:
    """Aplica las reglas de detección y devuelve la lista de hallazgos.

    Reglas:
      * R1: ``ConnInfo`` con ``is_external`` y ``direction=='outbound'`` y
        estado distinto de ESTAB -> Finding medium ``conexion_salida``.
      * R2: ``direction=='outbound'`` y ``state=='ESTAB'`` y ``is_external``
        -> Finding medium ``posible_c2``. R2 SUPERSEDE a R1 para la misma
        conexión (no se emiten ambos) para no duplicar eventos.

        NOTA (revisión auditor externo 2026-07-11): R2 NO es ``high`` por
        defecto. Una conexión saliente ESTABLISHED a IP externa es comportamiento
        NORMAL de navegador/updates. Elevarla a ``high`` generaría falsos
        positivos crónicos y rompería el KPI "0 falsos positivos" de mission.md
        antes de tener línea base (Fase 3). ``high`` se reserva para match contra
        threat-intel (Fase 4) o combinación de señales (proceso desconocido +
        puerto no estándar + IP externa).
      * R3: cada ``ProcInfo`` con ``has_net=True`` cuyo ``name`` NO está en
        ``baseline['known_processes']`` -> Finding low ``proc_red_nuevo``.

    ``baseline`` puede ser ``None``; en ese caso no hay procesos conocidos.
    El timestamp de cada hallazgo usa ``time.time()``.
    """
    findings: list[Finding] = []
    now = time.time()

    # --- R1 / R2: reglas sobre conexiones ----------------------------------
    # R2 (ESTAB saliente) SUPERSEDE a R1: no se emiten ambos findings para la
    # misma conexión, para no duplicar eventos (ruido). R1 cubre el caso
    # outbound en estado no ESTAB (p.ej. SYN-SENT); R2 cubre ESTAB.
    for c in conns:
        if getattr(c, "is_external", False) and getattr(c, "direction", "") == "outbound":
            remote = f"{c.remote_ip}:{c.remote_port}"
            if getattr(c, "state", "") == "ESTAB":
                # R2: conexión ESTABLISHED saliente a externo.
                # Severidad medium por defecto (revisión auditor: no high a ciegas,
                # ver docstring). Se eleva a high SOLO si la IP remota coincide
                # con un IOC de threat-intel (Fase 4).
                ioc = None
                if iocs:
                    from centinela.threat_intel import match_ip

                    ioc = match_ip(c.remote_ip, iocs)
                sev = "high" if ioc else "medium"
                findings.append(
                    Finding(
                        ts=now,
                        severity=sev,
                        kind="posible_c2",
                        summary=(
                            f"Conexión ESTABLISHED saliente a {remote} "
                            + (f"— C2 CONOCIDO [{ioc['type']}]: {ioc['note']}"
                               if ioc else "— posible canal C2/exfiltración")
                        ),
                        detail=(
                            f"process={c.process} pid={c.pid} "
                            f"local_addr={c.local_addr} remote={remote} "
                            f"state={c.state}"
                            f"{(' ioc=' + ioc['ip']) if ioc else ''}"
                        ),
                        raw=repr(c),
                        pid=c.pid,
                        remote_ip=c.remote_ip,
                    )
                )
            else:
                # R1: conexión saliente a externo en estado no ESTAB.
                findings.append(
                    Finding(
                        ts=now,
                        severity="medium",
                        kind="conexion_salida",
                        summary=f"Conexión saliente a {remote} ({c.state})",
                        detail=(
                            f"process={c.process} pid={c.pid} "
                            f"local_addr={c.local_addr} remote={remote} "
                            f"state={c.state} direction={c.direction}"
                        ),
                        raw=repr(c),
                        pid=c.pid,
                        remote_ip=c.remote_ip,
                    )
                )

    # --- R3: procesos con red no habituales --------------------------------
    # Criterio de "base activa" UNIFICADO en baseline.is_active() (importado
    # arriba). Si la base NO está activa ({} recién instalado, o None), R3 SÍ
    # dispara. Si está activa, R3 se SUPRIME y baseline_change (diff) cubre la
    # señal. Evita doble hallazgo R3 + baseline_change en cualquier ruta.

    known = set()
    baseline_active = baseline_is_active(baseline) if baseline else False
    if baseline:
        known = set(baseline.get("known_processes") or set())
    if not baseline_active:
        for p in procs:
            if getattr(p, "has_net", False) and p.name not in known:
                findings.append(
                    Finding(
                        ts=now,
                        severity="low",
                        kind="proc_red_nuevo",
                        summary=(
                            f"Proceso '{p.name}' (pid {p.pid}) "
                            "con actividad de red no habitual"
                        ),
                        detail=f"cmdline={p.cmdline!r}",
                        raw=repr(p),
                        pid=p.pid,
                    )
                )

    return findings
