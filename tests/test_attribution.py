"""Tests del fail-visible de atribución de procesos (proc=NULL en store)."""
from __future__ import annotations

from centinela.sensors.net import ConnInfo, _attribution_missing


def _conn(pid: int | None) -> ConnInfo:
    return ConnInfo(
        pid=pid,
        process=None,
        local_addr="1.2.3.4:1",
        remote_addr="8.8.8.8:443",
        remote_ip="8.8.8.8",
        remote_port=443,
        state="ESTAB",
        direction="outbound",
        is_external=True,
    )


def test_attribution_missing_all_none():
    # Todas las conexiones sin pid => ss sin permisos; el sensor debe avisar.
    assert _attribution_missing([_conn(None), _conn(None)]) is True


def test_attribution_missing_any_pid():
    # Con UNA conexión con pid, la atribución existe: no hay que avisar.
    assert _attribution_missing([_conn(123), _conn(None)]) is False


def test_attribution_missing_empty():
    # Sin conexiones no hay nada que atribuir; no avisar.
    assert _attribution_missing([]) is False
