# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests unitarios del sensor de red (parsing de ss sintético)."""
from __future__ import annotations

from centinela.sensors.net import (
    ConnInfo,
    PortInfo,
    _is_external_ip,
    _parse_ss_addr,
    collect_connections,
    collect_listening_ports,
)


def test_parse_ss_addr_ipv4():
    ip, port = _parse_ss_addr("0.0.0.0:22")
    assert ip == "0.0.0.0" and port == 22


def test_parse_ss_addr_ipv4_zone():
    ip, port = _parse_ss_addr("127.0.0.53%lo:53")
    assert ip == "127.0.0.53%lo" and port == 53


def test_parse_ss_addr_ipv6():
    ip, port = _parse_ss_addr("[::]:22")
    assert ip == "::" and port == 22


def test_parse_ss_addr_ipv6_zone():
    ip, port = _parse_ss_addr("[fe80::1%eth0]:546")
    assert ip == "fe80::1%eth0" and port == 546


def test_is_external_ip():
    assert _is_external_ip("104.18.3.115") is True
    assert _is_external_ip("8.8.8.8") is True
    assert _is_external_ip("10.0.0.5") is False
    assert _is_external_ip("192.168.1.10") is False
    assert _is_external_ip("127.0.0.1") is False
    assert _is_external_ip("::1") is False
    assert _is_external_ip("fe80::1") is False


def test_collect_listening_ports_runs(monkeypatch):
    sample = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "tcp   LISTEN 0      128    0.0.0.0:22       0.0.0.0:*       users:((\"sshd\",pid=123,fd=3))\n"
    )

    def fake_run(*a, **k):
        class R:
            stdout = sample
        return R()

    monkeypatch.setattr("centinela.sensors.net.subprocess.run", fake_run)
    ports = collect_listening_ports()
    assert len(ports) == 1
    p: PortInfo = ports[0]
    assert p.port == 22 and p.proto == "tcp"
    assert p.pid == 123 and p.process == "sshd"


def test_collect_connections_inbound_when_local_port_listening(monkeypatch):
    # Bug hallado en auditoría 2026-07-11: la rama inbound era código muerto.
    # Si el puerto LOCAL está en listening_ports, una ESTAB a IP externa debe
    # clasificarse como inbound (alguien se conectó a nuestro servicio).
    # IP 1.1.1.1 es pública real (no reserved) -> _is_external_ip = True.
    sample = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "tcp   ESTAB 0      0      172.24.188.82:22  1.1.1.1:55555 users:((\"sshd\",pid=123,fd=3))\n"
    )

    def fake_run(*a, **k):
        class R:
            stdout = sample
        return R()

    def fake_ports(*a, **k):
        return [PortInfo(port=22, proto="tcp", addr="0.0.0.0", pid=1, process="sshd")]

    monkeypatch.setattr("centinela.sensors.net.subprocess.run", fake_run)
    monkeypatch.setattr("centinela.sensors.net.collect_listening_ports", fake_ports)
    conns = collect_connections()
    assert len(conns) == 1
    c = conns[0]
    assert c.is_external is True
    assert c.direction == "inbound", (
        f"debe ser inbound (puerto local 22 en escucha), fue {c.direction}"
    )


def test_collect_connections_outbound_when_local_port_not_listening(monkeypatch):
    # IP 1.1.1.1 pública real -> is_external True; sin puerto local en escucha
    # (50000 no está en listening) -> direction debe ser outbound.
    sample = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "tcp   ESTAB 0      0      172.24.188.82:50000 1.1.1.1:443 users:((\"curl\",pid=999,fd=4))\n"
    )

    def fake_run(*a, **k):
        class R:
            stdout = sample
        return R()

    def fake_ports(*a, **k):
        return []

    monkeypatch.setattr("centinela.sensors.net.subprocess.run", fake_run)
    monkeypatch.setattr("centinela.sensors.net.collect_listening_ports", fake_ports)
    conns = collect_connections()
    assert len(conns) == 1
    assert conns[0].direction == "outbound"


def test_collect_connections_outbound_external(monkeypatch):
    sample = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "tcp   ESTAB 0      0      172.24.188.82:50000 104.18.3.115:443 users:((\"curl\",pid=999,fd=4))\n"
    )

    def fake_run(*a, **k):
        class R:
            stdout = sample
        return R()

    def fake_ports(*a, **k):
        return []

    monkeypatch.setattr("centinela.sensors.net.subprocess.run", fake_run)
    monkeypatch.setattr("centinela.sensors.net.collect_listening_ports", fake_ports)
    conns = collect_connections()
    assert len(conns) == 1
    c: ConnInfo = conns[0]
    assert c.is_external is True
    assert c.direction == "outbound"
    assert c.remote_ip == "104.18.3.115" and c.remote_port == 443
    assert c.process == "curl"
