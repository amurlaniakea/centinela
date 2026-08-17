"""Guarda de regresión de la unidad systemd de watch (atribución de procesos).

Sin CAP_SYS_PTRACE, `ss -tnp` no ve el proceso de conexiones de otros
usuarios y el store se llena de proc=NULL (los filtros de watch por
proceso dejan de funcionar). Esta unidad es el único lugar donde se
declara esa capacidad; si alguien la quita, estos tests lo cazan.
"""
from __future__ import annotations

from pathlib import Path

UNIT = Path(__file__).resolve().parents[1] / "src/centinela/data/centinela-watch.service"


def test_watch_unit_has_ptrace_ambient():
    text = UNIT.read_text()
    assert "AmbientCapabilities=CAP_SYS_PTRACE" in text


def test_watch_unit_ptrace_not_blocked_by_no_new_privs():
    # AmbientCapabilities + NoNewPrivileges=yes son incompatibles: systemd
    # ignora las ambient. La unidad debe declarar NoNewPrivileges=no.
    text = UNIT.read_text()
    assert "NoNewPrivileges=no" in text


def test_watch_unit_cannot_contain():
    # watch sigue SIN capacidades de contención: solo la línea
    # AmbientCapabilities= declara qué se otorga (nada de kill/block).
    text = UNIT.read_text()
    caps_line = next(
        line for line in text.splitlines() if line.startswith("AmbientCapabilities=")
    )
    assert caps_line == "AmbientCapabilities=CAP_SYS_PTRACE"


def test_watch_unit_no_root():
    text = UNIT.read_text()
    assert "User=centinela" in text
