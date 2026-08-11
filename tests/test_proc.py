# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests unitarios del sensor de procesos (usa /proc real del host)."""
from __future__ import annotations

from centinela.sensors.proc import ProcInfo, collect_processes


def test_collect_processes_runs():
    procs = collect_processes()
    assert isinstance(procs, list)
    assert len(procs) > 0
    p = procs[0]
    assert isinstance(p, ProcInfo)
    assert isinstance(p.pid, int)
    assert isinstance(p.name, str)


def test_proc_self_consistency():
    procs = collect_processes()
    for p in procs:
        assert p.pid > 0
        assert isinstance(p.has_net, bool)
        # cmdline puede ser vacío pero debe ser str
        assert isinstance(p.cmdline, str)
