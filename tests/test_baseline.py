# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests de línea base (baseline)."""
from __future__ import annotations

from centinela.baseline import diff, is_active, load, propose, save, suppresses
from centinela.sensors.net import PortInfo
from centinela.sensors.proc import ProcInfo


def _proc(name, pid, has_net=True):
    return ProcInfo(pid=pid, name=name, ppid=1, cmdline=name, has_net=has_net)


def _port(port, proto="tcp"):
    return PortInfo(port=port, proto=proto, addr="0.0.0.0", pid=1, process="x")


def test_propose_extracts_names_and_ports():
    procs = [_proc("chrome", 100), _proc("sshd", 200)]
    ports = [_port(22), _port(443)]
    b = propose(procs, ports)
    assert "chrome" in b["known_processes"]
    assert "sshd" in b["known_processes"]
    assert b["known_ports"][22] == "tcp"
    assert b["known_ports"][443] == "tcp"


def test_save_load_roundtrip(tmp_path, monkeypatch):
    # Redirige BASE_PATH al tmp para no tocar ~/.centinela
    import centinela.baseline as bl
    monkeypatch.setattr(bl, "BASE_PATH", tmp_path / "baseline.yaml")
    b = {"known_processes": {"chrome": [100]}, "known_ports": {22: "tcp"}}
    save(b)
    loaded = load()
    assert loaded == b


def test_load_corrupt_returns_empty(tmp_path, monkeypatch):
    import centinela.baseline as bl
    p = tmp_path / "baseline.yaml"
    p.write_text(": : : not valid yaml : :\n  - [")
    monkeypatch.setattr(bl, "BASE_PATH", p)
    # load captura el error y devuelve {} (no revienta)
    assert load() == {}


def test_suppresses_true_false():
    b = {"known_processes": {"chrome": [100]}, "known_ports": {}}
    assert suppresses(b, "chrome") is True
    assert suppresses(b, "weirdapp") is False


def test_diff_detects_new_and_missing():
    b = {"known_processes": {"chrome": [100], "oldapp": [5]}, "known_ports": {}}
    procs = [_proc("chrome", 100), _proc("weirdapp", 300)]
    changes = diff(b, procs)
    assert any("weirdapp" in c for c in changes)          # nuevo
    assert any("oldapp" in c for c in changes)            # ausente


def test_diff_empty_baseline_returns_empty():
    # Bug de duplicación con baseline={}: diff contra {} (recién instalado)
    # debe devolver [], no reportar todo como "proceso nuevo". Mismo criterio
    # de is_active() que usa R3.
    procs = [_proc("weirdapp", 300)]
    assert diff({}, procs) == []


def test_is_active_criteria():
    # {} o None no son base activa; solo con contenido real.
    assert is_active({}) is False
    assert is_active(None) is False
    assert is_active({"known_processes": {}}) is False
    assert is_active({"known_ports": {}}) is False
    assert is_active({"known_processes": {"x": [1]}}) is True
    assert is_active({"known_ports": {22: "tcp"}}) is True


def test_scan_suppresses_known_proc(monkeypatch):
    # R3 no debe disparar para proceso en la base.
    from centinela.engine import evaluate

    baseline = {"known_processes": {"weirdapp"}, "known_ports": {}}
    procs = [_proc("weirdapp", 5)]
    f = evaluate([], procs, baseline)
    assert not [x for x in f if x.kind == "proc_red_nuevo"]


def test_commit_shows_proposed_before_confirm(capsys, monkeypatch, tmp_path):
    # cmd_baseline_commit debe imprimir el contenido propuesto antes de preguntar,
    # y con 'n' no debe escribir el archivo.
    import builtins

    import centinela.baseline as bl
    import centinela.cli as cli

    tmp = tmp_path / "centinela_bl_test.yaml"
    monkeypatch.setattr(bl, "BASE_PATH", tmp)
    monkeypatch.setattr(cli.net, "collect_listening_ports", lambda: [_port(22)])
    monkeypatch.setattr(cli.proc, "collect_processes", lambda: [_proc("weirdapp", 5)])
    # Conexión con pid 5 para que el cruce marque has_net=True en weirdapp.
    monkeypatch.setattr(
        cli.net, "collect_connections",
        lambda: [cli.net.ConnInfo(
            pid=5, process="weirdapp", local_addr="1.2.3.4",
            remote_addr="1.2.3.4:80", remote_ip="1.2.3.4", remote_port=80,
            state="ESTAB", direction="outbound", is_external=True,
        )],
    )
    # Simular respuesta 'n' del usuario.
    monkeypatch.setattr(builtins, "input", lambda *a, **k: "n")

    class A:
        yes = False
        dry_run = False

    cli.cmd_baseline_commit(A())
    out = capsys.readouterr().out
    assert "Línea base a guardar" in out
    assert "weirdapp" in out
    assert not tmp.exists(), "con 'n' no debe escribir la base"
