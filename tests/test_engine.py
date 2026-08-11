# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests unitarios del motor de decisión (evaluate)."""
from __future__ import annotations

from centinela.engine import evaluate
from centinela.sensors.net import ConnInfo
from centinela.sensors.proc import ProcInfo


def _conn(**kw) -> ConnInfo:
    pid: int = kw.get("pid", 1)
    process: str | None = kw.get("process", "x")
    local_addr: str = kw.get("local_addr", "1.2.3.4")
    remote_addr: str = kw.get("remote_addr", "104.18.3.115:443")
    remote_ip: str = kw.get("remote_ip", "104.18.3.115")
    remote_port: int | None = kw.get("remote_port", 443)
    state: str = kw.get("state", "ESTAB")
    direction: str = kw.get("direction", "outbound")
    is_external: bool = kw.get("is_external", True)
    return ConnInfo(
        pid=pid, process=process, local_addr=local_addr,
        remote_addr=remote_addr, remote_ip=remote_ip,
        remote_port=remote_port, state=state, direction=direction,
        is_external=is_external,
    )


def test_r1_medium_outbound_external():
    f = evaluate([_conn(state="SYN-SENT")], [])
    kinds = {x.kind for x in f}
    assert "conexion_salida" in kinds
    sevs = {x.severity for x in f if x.kind == "conexion_salida"}
    assert "medium" in sevs


def test_r2_medium_not_high_estab():
    # revisión auditor externo: R2 debe ser medium, NO high
    f = evaluate([_conn(state="ESTAB")], [])
    c2 = [x for x in f if x.kind == "posible_c2"]
    assert len(c2) == 1
    assert c2[0].severity == "medium"


def test_r2_supersedes_r1_no_duplicate():
    # R2 (ESTAB) SUPERSEDE a R1: una conexión ESTAB-externa debe generar
    # UN solo finding (posible_c2), NO dos (posible_c2 + conexion_salida).
    f = evaluate([_conn(state="ESTAB")], [])
    kinds = [x.kind for x in f]
    assert kinds.count("posible_c2") == 1
    assert "conexion_salida" not in kinds, "R1 no debe duplicar cuando R2 aplica"


def test_r1_emitted_when_not_estab():
    # R1 sí debe emitirse para conexiones outbound no ESTAB (p.ej. SYN-SENT).
    f = evaluate([_conn(state="SYN-SENT")], [])
    kinds = [x.kind for x in f]
    assert "conexion_salida" in kinds
    assert "posible_c2" not in kinds


def test_r3_low_unknown_proc():
    f = evaluate([], [ProcInfo(pid=5, name="weirdapp", ppid=1, cmdline="weirdapp", has_net=True)])
    r3 = [x for x in f if x.kind == "proc_red_nuevo"]
    assert len(r3) == 1
    assert r3[0].severity == "low"


def test_baseline_suppresses_r3():
    baseline = {"known_processes": {"weirdapp"}}
    f = evaluate(
        [],
        [ProcInfo(pid=5, name="weirdapp", ppid=1, cmdline="weirdapp", has_net=True)],
        baseline=baseline,
    )
    r3 = [x for x in f if x.kind == "proc_red_nuevo"]
    assert len(r3) == 0


def test_r3_active_when_empty_baseline_dict():
    # Caso de instalación nueva: baseline={} (sin archivo). R3 SÍ debe disparar
    # (es la ausencia de base, no una base vacía real), y diff debe devolver []
    # (mismo criterio). Así el proceso aparece UNA vez (proc_red_nuevo), no
    # duplicado con baseline_change. Reproduce el bug de duplicación con {}.
    from centinela.baseline import diff as baseline_diff

    procs = [ProcInfo(pid=5, name="weirdapp", ppid=1, cmdline="weirdapp", has_net=True)]
    f = evaluate([], procs, baseline={})
    r3 = [x for x in f if x.kind == "proc_red_nuevo"]
    assert len(r3) == 1
    # diff contra {} debe ser [] (no duplicar con baseline_change).
    assert baseline_diff({}, procs) == []


def test_r3_suppressed_when_baseline_active():
    # Base activa (tiene known_ports) pero el proceso NO está en known_processes:
    # R3 se SUPRIME porque baseline_change (en cli) cubre la señal. Evita el
    # doble hallazgo R3 + baseline_change.
    baseline = {"known_processes": {}, "known_ports": {22: "tcp"}}
    f = evaluate(
        [],
        [ProcInfo(pid=5, name="weirdapp", ppid=1, cmdline="weirdapp", has_net=True)],
        baseline=baseline,
    )
    r3 = [x for x in f if x.kind == "proc_red_nuevo"]
    assert len(r3) == 0
