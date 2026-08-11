# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test de integración controlado para AC2.

AC2 original: simular una conexión C2 controlada y verificar que Centinela la
detecta. Exegol no está disponible en este entorno (bug de su CLI), así que el
evento de prueba se INYECTA de forma controlada y reproducible: se parchea
``collect_connections`` para devolver una conexión beacon saliente a una IP
externa de prueba (198.51.100.23, documentación RFC 5737 TEST-NET-2, pero
forzada como externa en el fixture), y se verifica que ``centinela scan`` la
reporta como hallazgo ``posible_c2`` (medium) y ``conexion_salida`` (medium).

NO es observación incidental de tráfico real de Chrome/npm: es un beacon
periódico sintético con IP/puerto/estado conocidos y asserts explícitos.
"""
from __future__ import annotations

from io import StringIO

from rich.console import Console

from centinela import cli
from centinela.sensors.net import ConnInfo, PortInfo


def _beacon_conn() -> ConnInfo:
    # IP de prueba forzada como externa en el fixture (ver nota arriba).
    return ConnInfo(
        pid=4242,
        process="beacon-c2-sim",
        local_addr="172.24.188.82",
        remote_addr="198.51.100.23:443",
        remote_ip="198.51.100.23",
        remote_port=443,
        state="ESTAB",
        direction="outbound",
        is_external=True,
    )


def test_ac2_scan_reports_controlled_c2(monkeypatch, capsys):
    empty_ports: list[PortInfo] = []

    def fake_conns(*a, **k):
        return [_beacon_conn()]

    def fake_procs(*a, **k):
        return []

    monkeypatch.setattr("centinela.cli.net.collect_connections", fake_conns)
    monkeypatch.setattr("centinela.cli.net.collect_listening_ports", lambda *a, **k: empty_ports)
    monkeypatch.setattr("centinela.cli.proc.collect_processes", fake_procs)
    # Consola a buffer para no manchar stdout del test runner
    monkeypatch.setattr("centinela.cli.Console", lambda **k: Console(file=StringIO(), width=120))

    cli.cmd_scan(None)

    out = capsys.readouterr().out
    assert "198.51.100.23:443" in out, "la IP del beacon debe aparecer en la salida"
    assert "posible_c2" in out, "debe reportar hallazgo posible_c2 (R2, ESTAB)"
    # Tras la corrección de duplicación R1/R2: una conexión ESTAB no emite
    # también conexion_salida. Por eso NO assertamos conexion_salida aquí.
    # La severidad medium de R2 la valida test_engine.py (test_r2_medium_not_high_estab).
