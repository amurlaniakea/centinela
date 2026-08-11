# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test de la cadena exacta ref_id -> hallazgo (cierra hueco de Fase 5)."""
from __future__ import annotations

import centinela.cli as cli
import centinela.store as store
from centinela.agent_bridge import write_notify
from centinela.engine import Finding


def _c2(remote_ip, summary):
    return Finding(
        ts=1.0, severity="high", kind="posible_c2", summary=summary,
        detail="", raw="", pid=None, remote_ip=remote_ip,
    )


def test_get_finding_by_notify_id_exact(tmp_path, monkeypatch):
    # Dos posible_c2 distintos: A (notificado) y B (aparece después).
    # Confirmar ref_id de A debe recuperar A, no B.

    db = tmp_path / "store.db"
    monkeypatch.setattr(store, "STORE_PATH", db)
    store.init_store()

    f_a = _c2("203.0.113.10", "A")
    f_b = _c2("203.0.113.20", "B")
    # Notificamos A -> nos da un id.
    monkeypatch.setattr(cli, "store", store)
    msg = write_notify(f_a, path=tmp_path / "outbox.jsonl")
    store.log_event(f_a, notify_id=msg["id"])
    # B aparece DESPUÉS en el store (sin notify_id).
    store.log_event(f_b)

    rec = store.get_finding_by_notify_id(msg["id"])
    assert rec is not None
    assert rec["remote_ip"] == "203.0.113.10"   # el de A, no el de B
    assert rec["summary"] == "A"


def test_agent_poll_applies_exact_notified(tmp_path, monkeypatch):
    # cmd_agent_poll con confirm de ref_id=A debe contener A, no B.
    import centinela.agent_bridge as ab

    # Redirige rutas de agent_bridge a tmp.
    monkeypatch.setattr(ab, "AGENT_DIR", tmp_path / "agent_dir")
    for name in ("OUTBOX", "INBOX", "NOTIFIED", "CONSUMED"):
        monkeypatch.setattr(ab, name, tmp_path / "agent_dir" / (name.lower() + ".jsonl"))
    # Redirige store a tmp.
    db = tmp_path / "store.db"
    monkeypatch.setattr(store, "STORE_PATH", db)
    store.init_store()

    f_a = _c2("203.0.113.10", "A")
    f_b = _c2("203.0.113.20", "B")
    msg = write_notify(f_a, path=tmp_path / "agent_dir" / "outbox.jsonl")
    store.log_event(f_a, notify_id=msg["id"])
    store.log_event(f_b)  # B aparece después

    # El agente confirma el ref_id de A.
    inbox = tmp_path / "agent_dir" / "inbox.jsonl"
    inbox.parent.mkdir(parents=True, exist_ok=True)
    inbox.write_text(f'{{"schema_version":1,"ref_id":"{msg["id"]}","confirm":true}}\n')

    applied = {}
    class FakeResult:
        def __init__(self, ip):
            self.action = "block_ip"
            self.target = ip
            self.reverse = f"iptables -D OUTPUT -d {ip} -j DROP"
    monkeypatch.setattr(
        ab, "apply_containment",
        lambda f, yes, dry_run=False: applied.update(ip=f.remote_ip) or FakeResult(f.remote_ip),
    )

    class A:
        kind = "posible_c2"
        dry_run = False

    cli.cmd_agent_poll(A())
    # Debe haber aplicado contra la IP de A (203.0.113.10), NO la de B.
    assert applied.get("ip") == "203.0.113.10"
