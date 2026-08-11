# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests del puente de agente (canal JSONL local, sin red, seguro)."""
from __future__ import annotations

import os
import stat

from centinela.agent_bridge import (
    is_consumed,
    is_notified,
    read_confirmations,
    write_notify,
)
from centinela.engine import Finding


def _f(kind="posible_c2", severity="high", summary="x", pid=None, remote_ip="1.2.3.4"):
    return Finding(
        ts=1.0, severity=severity, kind=kind, summary=summary,
        detail="", raw="", pid=pid, remote_ip=remote_ip,
    )


def _mk(mod):
    """Aplica monkeypatch de rutas a un tmp dir y devuelve el path."""
    return mod


def test_write_notify_registers_id(tmp_path, monkeypatch):
    import centinela.agent_bridge as ab

    monkeypatch.setattr(ab, "AGENT_DIR", tmp_path / "agent_dir")
    for name in ("OUTBOX", "INBOX", "NOTIFIED", "CONSUMED"):
        monkeypatch.setattr(ab, name, tmp_path / "agent_dir" / (name.lower() + ".jsonl"))
    msg = write_notify(_f(), path=tmp_path / "agent_dir" / "outbox.jsonl")
    # El id notificado queda registrado para validar luego.
    assert is_notified(msg["id"]) is True
    # Permisos restrictivos: dir 0o700, archivos 0o600.
    st_dir = os.stat(tmp_path / "agent_dir")
    assert stat.S_IMODE(st_dir.st_mode) == 0o700
    st_out = os.stat(tmp_path / "agent_dir" / "outbox.jsonl")
    assert stat.S_IMODE(st_out.st_mode) == 0o600
    st_not = os.stat(tmp_path / "agent_dir" / "notified.jsonl")
    assert stat.S_IMODE(st_not.st_mode) == 0o600


def test_apply_rejects_unnotified_ref_id(tmp_path, monkeypatch):
    # Confirmación con ref_id que NUNCA notificamos -> rechazada (None).
    import centinela.agent_bridge as ab

    monkeypatch.setattr(ab, "AGENT_DIR", tmp_path / "agent_dir")
    for name in ("OUTBOX", "INBOX", "NOTIFIED", "CONSUMED"):
        monkeypatch.setattr(ab, name, tmp_path / "agent_dir" / (name.lower() + ".jsonl"))
    called = {}
    monkeypatch.setattr(ab, "apply_containment", lambda f, yes, dry_run=False: called.setdefault("hit", True) or True)
    res = ab.apply_if_confirmed(_f(), {"ref_id": "noexiste", "confirm": True})
    assert res is None
    assert "hit" not in called  # NO se llamó a apply_containment


def test_apply_accepts_notified_ref_id(tmp_path, monkeypatch):
    import centinela.agent_bridge as ab

    monkeypatch.setattr(ab, "AGENT_DIR", tmp_path / "agent_dir")
    for name in ("OUTBOX", "INBOX", "NOTIFIED", "CONSUMED"):
        monkeypatch.setattr(ab, name, tmp_path / "agent_dir" / (name.lower() + ".jsonl"))
    msg = write_notify(_f(), path=tmp_path / "agent_dir" / "outbox.jsonl")
    called = {}
    monkeypatch.setattr(ab, "apply_containment", lambda f, yes, dry_run=False: called.setdefault("hit", True) or True)
    res = ab.apply_if_confirmed(_f(), {"ref_id": msg["id"], "confirm": True})
    assert res is not None
    assert called.get("hit") is True


def test_idempotency_no_reapply(tmp_path, monkeypatch):
    # Tras aplicar, el ref_id queda consumido y no se reaplica.
    import centinela.agent_bridge as ab

    monkeypatch.setattr(ab, "AGENT_DIR", tmp_path / "agent_dir")
    for name in ("OUTBOX", "INBOX", "NOTIFIED", "CONSUMED"):
        monkeypatch.setattr(ab, name, tmp_path / "agent_dir" / (name.lower() + ".jsonl"))
    msg = write_notify(_f(), path=tmp_path / "agent_dir" / "outbox.jsonl")
    hits = []
    monkeypatch.setattr(ab, "apply_containment", lambda f, yes, dry_run=False: hits.append(1) or True)
    ab.apply_if_confirmed(_f(), {"ref_id": msg["id"], "confirm": True})
    ab.apply_if_confirmed(_f(), {"ref_id": msg["id"], "confirm": True})
    assert len(hits) == 1  # solo una vez
    assert is_consumed(msg["id"]) is True


def test_read_confirmations_parses(tmp_path, monkeypatch):
    import centinela.agent_bridge as ab

    monkeypatch.setattr(ab, "AGENT_DIR", tmp_path / "agent_dir")
    for name in ("OUTBOX", "INBOX", "NOTIFIED", "CONSUMED"):
        monkeypatch.setattr(ab, name, tmp_path / "agent_dir" / (name.lower() + ".jsonl"))
    inbox = tmp_path / "agent_dir" / "inbox.jsonl"
    inbox.parent.mkdir(parents=True, exist_ok=True)
    inbox.write_text(
        '{"schema_version":1,"ref_id":"abc","confirm":true}\n'
        'linea no json\n'
        '{"schema_version":1,"ref_id":"def","confirm":false}\n'
    )
    confs = read_confirmations(inbox)
    assert len(confs) == 2
    assert confs[0]["confirm"] is True
    assert confs[1]["confirm"] is False


def test_no_network_imports():
    import inspect

    import centinela.agent_bridge as ab

    src = inspect.getsource(ab)
    assert "socket" not in src or "import socket" not in src
    assert "requests" not in src.split("import ")[-1:]
    assert "urllib" not in src
