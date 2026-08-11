# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test de I15: cmd_notify no duplica filas en el store."""
from __future__ import annotations

import centinela.cli as cli
import centinela.store as store
from centinela.agent_bridge import write_notify


def _count_rows():
    conn = __import__("sqlite3").connect(str(store.STORE_PATH))
    try:
        return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        conn.close()


def test_notify_does_not_duplicate_row(tmp_path, monkeypatch):
    # scan guarda el hallazgo (sin notify_id). notify debe MARCAR la fila
    # existente, no insertar una segunda.
    from centinela.engine import Finding

    db = tmp_path / "store.db"
    monkeypatch.setattr(store, "STORE_PATH", db)
    store.init_store()

    kind = "posible_c2"
    f = Finding(ts=1.0, severity="high", kind=kind, summary="x",
                detail="", raw="", pid=None, remote_ip="203.0.113.10")
    # Simula lo que _do_scan hizo: una fila sin notify_id.
    store.log_event(f)
    assert _count_rows() == 1
    rec = store.get_last_finding_by_kind(kind)
    assert rec is not None

    # cmd_notify sobre esa fila.
    msg = write_notify(f)
    cli.store.set_notify_id(kind, msg["id"], ts=rec["ts"])

    # Una sola fila, con notify_id correcto.
    assert _count_rows() == 1
    found = store.get_finding_by_notify_id(msg["id"])
    assert found is not None
    assert found["remote_ip"] == "203.0.113.10"
