# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests de containment (con mock, sin tocar firewall real)."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

from centinela.containment import (
    apply_containment,
    block_ip,
    kill_proc,
    propose_containment,
)
from centinela.engine import Finding


def _finding(kind: str, detail: str = "", summary: str = "", pid=None, remote_ip=None) -> Finding:
    return Finding(
        ts=1.0, severity="medium", kind=kind, summary=summary, detail=detail,
        raw="", pid=pid, remote_ip=remote_ip,
    )


# --- propose / dry-run / confirmación ------------------------------------

def test_propose_containment_posible_c2_no_exec():
    f = _finding("posible_c2", remote_ip="1.2.3.4")
    plan = propose_containment(f)
    assert "no ejecutado" in plan
    assert "1.2.3.4" in plan


def test_block_ip_dry_run_does_not_call_subprocess():
    with patch("centinela.containment.subprocess.run") as mock_run:
        r = block_ip("1.2.3.4", dry_run=True)
    assert r.applied is False
    assert "1.2.3.4" in r.reverse
    mock_run.assert_not_called()


def test_apply_containment_requires_confirmation():
    f = _finding("posible_c2", remote_ip="9.9.9.9")
    with patch("centinela.containment.subprocess.run") as mock_run:
        r = apply_containment(f, yes=False)
    assert r is None
    mock_run.assert_not_called()


# --- PUNTO 1 (auditor): block_ip usa OUTPUT/-d (salida), NO INPUT/-s ----

def test_block_ip_uses_output_daddr_not_input_saddr():
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return MagicMock()

    with patch("centinela.containment.subprocess.run", fake_run), \
         patch("centinela.containment._require_sudo", lambda: None), \
         patch("centinela.containment._firewall_backend", lambda: "iptables"):
        block_ip("9.9.9.9", dry_run=False)
    cmd = captured["cmd"]
    # Debe ser OUTPUT y -d (destino), para cortar tráfico SALIENTE hacia el C2.
    assert "OUTPUT" in cmd, f"esperado OUTPUT, fue {cmd}"
    assert "-d" in cmd, f"esperado -d (destino), fue {cmd}"
    assert "INPUT" not in cmd, f"no debe ser INPUT (solo entrante), fue {cmd}"
    assert "-s" not in cmd, f"no debe ser -s (origen), fue {cmd}"


def test_block_ip_nft_uses_output_daddr():
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return MagicMock()

    with patch("centinela.containment.subprocess.run", fake_run), \
         patch("centinela.containment._require_sudo", lambda: None), \
         patch("centinela.containment._firewall_backend", lambda: "nft"):
        block_ip("9.9.9.9", dry_run=False)
    cmd = captured["cmd"]
    assert "output" in cmd, f"nft debe usar cadena output, fue {cmd}"
    assert "daddr" in cmd, f"nft debe usar daddr (destino), fue {cmd}"


# --- PUNTO 2/3 (auditor): kill_proc verifica identidad antes de matar ----

def test_kill_proc_checks_identity_before_kill():
    # PID existe pero su comm NO coincide con expected_name -> aborta.
    with patch("centinela.containment._proc_comm", lambda pid: "sshd"), \
         patch("centinela.containment.subprocess.run") as mock_run, \
         patch("centinela.containment._require_sudo", lambda: None):
        try:
            kill_proc(4242, expected_name="weirdapp", dry_run=False)
            assert False, "debió abortar por identidad distinta"
        except ValueError as e:
            assert "no corresponde" in str(e)
    mock_run.assert_not_called()


def test_kill_proc_aborts_on_missing_pid():
    # PID ya no existe (PID-reuse) -> aborta, no mata a ciegas.
    with patch("centinela.containment._proc_comm", lambda pid: None), \
         patch("centinela.containment.subprocess.run") as mock_run, \
         patch("centinela.containment._require_sudo", lambda: None):
        try:
            kill_proc(4242, expected_name="weirdapp", dry_run=False)
            assert False, "debió abortar por PID inexistente"
        except ValueError as e:
            assert "ya no existe" in str(e)
    mock_run.assert_not_called()


def test_kill_proc_executes_when_identity_matches():
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return MagicMock()

    with patch("centinela.containment._proc_comm", lambda pid: "weirdapp"), \
         patch("centinela.containment.subprocess.run", fake_run), \
         patch("centinela.containment._require_sudo", lambda: None):
        r = kill_proc(4242, expected_name="weirdapp", dry_run=False)
    assert r is not None and r.applied is True and r.target == "4242"
    assert captured["cmd"] == ["kill", "-TERM", "4242"]


def test_kill_proc_protected_pid_rejected():
    with patch("centinela.containment._require_sudo", lambda: None):
        try:
            kill_proc(1, expected_name="systemd", dry_run=False)
            assert False, "PID 1 no debe poderse matar"
        except ValueError as e:
            assert "protegido" in str(e)


# --- PUNTO 4 (auditor): apply_containment usa campos estructurados -------

def test_apply_containment_uses_structured_remote_ip():
    f = _finding("posible_c2", remote_ip="9.9.9.9")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return MagicMock()

    with patch("centinela.containment.subprocess.run", fake_run), \
         patch("centinela.containment._require_sudo", lambda: None), \
         patch("centinela.containment._firewall_backend", lambda: "iptables"):
        r = apply_containment(f, yes=True)
    assert r.action == "block_ip" and r.target == "9.9.9.9"
    assert "-d" in captured["cmd"]


def test_apply_containment_uses_structured_pid():
    f = _finding("proc_red_nuevo", summary="Proceso 'weirdapp' (pid 4242) ...", pid=4242)
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return MagicMock()

    with patch("centinela.containment._proc_comm", lambda pid: "weirdapp"), \
         patch("centinela.containment.subprocess.run", fake_run), \
         patch("centinela.containment._require_sudo", lambda: None):
        r = apply_containment(f, yes=True)
    assert r.action == "kill_proc" and r.target == "4242"
    assert captured["cmd"] == ["kill", "-TERM", "4242"]


def test_apply_containment_missing_structured_target_raises():
    # Sin remote_ip estructurado -> error claro, no regex sobre texto.
    f = _finding("posible_c2", detail="remote=9.9.9.9:443")
    try:
        apply_containment(f, yes=True)
        assert False, "debió fallar por falta de remote_ip estructurado"
    except ValueError as e:
        assert "remote_ip" in str(e)


def test_block_ip_without_sudo_raises():
    with patch("centinela.containment._require_sudo", side_effect=PermissionError("sudo")):
        try:
            block_ip("1.2.3.4", dry_run=False)
            assert False, "debió lanzar PermissionError"
        except PermissionError:
            pass
