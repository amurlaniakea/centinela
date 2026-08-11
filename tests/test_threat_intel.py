# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests de threat-intel (offline, sin red)."""
from __future__ import annotations

from centinela.engine import evaluate
from centinela.sensors.net import ConnInfo
from centinela.threat_intel import ThreatIntelFeed, load_iocs, match_ip

IOCS = {
    "ips": [
        {"ip": "203.0.113.66", "type": "c2", "note": "doc"},
        {"ip": "198.51.100.77", "type": "malware", "note": "doc"},
    ]
}


def _conn(ip, port=443):
    return ConnInfo(
        pid=5, process="x", local_addr="1.2.3.4",
        remote_addr=f"{ip}:{port}", remote_ip=ip, remote_port=port,
        state="ESTAB", direction="outbound", is_external=True,
    )


def test_match_ip_hit_and_miss():
    assert match_ip("203.0.113.66", IOCS)["type"] == "c2"
    assert match_ip("8.8.8.8", IOCS) is None
    assert match_ip("", IOCS) is None
    assert match_ip("1.1.1.1", {}) is None


def test_r2_elevated_to_high_with_ioc():
    f = evaluate([_conn("203.0.113.66")], [], baseline=None, iocs=IOCS)
    c2 = [x for x in f if x.kind == "posible_c2"]
    assert len(c2) == 1
    assert c2[0].severity == "high"
    assert "C2 CONOCIDO" in c2[0].summary


def test_r2_medium_without_ioc():
    # Misma IP pero sin pasar iocs -> medium.
    f = evaluate([_conn("203.0.113.66")], [], baseline=None, iocs=None)
    c2 = [x for x in f if x.kind == "posible_c2"]
    assert len(c2) == 1
    assert c2[0].severity == "medium"
    assert "C2 CONOCIDO" not in c2[0].summary


def test_no_elevation_for_unlisted_ip():
    f = evaluate([_conn("8.8.8.8")], [], baseline=None, iocs=IOCS)
    c2 = [x for x in f if x.kind == "posible_c2"]
    assert c2[0].severity == "medium"


def test_load_iocs_offline():
    # Carga el data/ioc.yaml empaquetado sin red.
    iocs = load_iocs()
    assert "ips" in iocs


def test_online_feed_stub_disabled():
    feed = ThreatIntelFeed(enabled=False)
    assert feed.fetch() == {}  # stub desactivado no hace red


def test_online_feed_stub_raises_when_enabled():
    feed = ThreatIntelFeed(enabled=True)
    try:
        feed.fetch()
        assert False, "debió lanzar NotImplementedError"
    except NotImplementedError:
        pass


def test_watch_path_applies_iocs(monkeypatch):
    # El camino watch debe cargar IOCs offline SIEMPRE (modo principal).
    # Simula cmd_watch forzando args.threat_intel=True y sensores con una
    # conexión a IP listada; el hallazgo debe salir high.
    import centinela.cli as cli
    from centinela.sensors.net import ConnInfo

    monkeypatch.setattr(cli.net, "collect_listening_ports", lambda: [])
    monkeypatch.setattr(cli.proc, "collect_processes", lambda: [])
    monkeypatch.setattr(
        cli.net, "collect_connections",
        lambda: [ConnInfo(
            pid=5, process="x", local_addr="1.2.3.4",
            remote_addr="203.0.113.66:443", remote_ip="203.0.113.66",
            remote_port=443, state="ESTAB", direction="outbound", is_external=True,
        )],
    )

    class A:
        threat_intel = True  # cmd_watch lo fuerza a True
        interval = 0.01

    findings = cli._do_scan(A())
    c2 = [f for f in findings if f.kind == "posible_c2"]
    assert len(c2) == 1
    assert c2[0].severity == "high"
    assert "C2 CONOCIDO" in c2[0].summary
    # Sin corchete suelto al final (bug cosmético corregido).
    assert c2[0].summary.rstrip().endswith("doc") or "]" not in c2[0].summary.rstrip()[-1:]


def test_summary_no_stray_bracket():
    # El summary elevado no debe tener un ']' suelto al final.
    iocs = load_iocs()
    f = evaluate([_conn("203.0.113.66")], [], baseline=None, iocs=iocs)
    c2 = [x for x in f if x.kind == "posible_c2"][0]
    assert not c2.summary.rstrip().endswith("]")
