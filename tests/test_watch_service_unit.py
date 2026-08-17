"""Guarda de regresión de la unidad systemd de watch (atribución de procesos).

`ss -tp` no resuelve el proceso de conexiones de otros usuarios con
CAP_SYS_PTRACE a uid no-root (verificado 2026-08-17: store con proc=NULL);
por eso watch corre como root pero con el bounding set RECORTADO: sin
CAP_KILL/CAP_NET_ADMIN/CAP_SYS_ADMIN no puede contener ni tocar red.
Si alguien cambia la unidad (quita ptrace, añade CAP_KILL,...), estos
tests lo cazan.
"""
from __future__ import annotations

from pathlib import Path

UNIT = Path(__file__).resolve().parents[1] / "src/centinela/data/centinela-watch.service"


def test_watch_unit_has_ptrace_in_bounding():
    text = UNIT.read_text()
    bounding = next(
        line for line in text.splitlines()
        if line.startswith("CapabilityBoundingSet=")
    )
    assert "CAP_SYS_PTRACE" in bounding


def test_watch_unit_runs_as_root():
    text = UNIT.read_text()
    assert "User=root" in text


def test_watch_unit_cannot_contain():
    # Sin CAP_KILL/NET_ADMIN/SYS_ADMIN: watch solo lee y alerta.
    text = UNIT.read_text()
    bounding = next(
        line for line in text.splitlines()
        if line.startswith("CapabilityBoundingSet=")
    )
    assert "CAP_KILL" not in bounding
    assert "CAP_NET_ADMIN" not in bounding
    assert "CAP_SYS_ADMIN" not in bounding


def test_watch_unit_no_new_privs():
    text = UNIT.read_text()
    assert "NoNewPrivileges=yes" in text
