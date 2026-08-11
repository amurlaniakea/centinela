# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test de permisos modo grupo (CENTINELA_AGENT_GROUP) y fallo duro."""
from __future__ import annotations

import importlib

import pytest


def test_group_missing_is_hard_error(monkeypatch, tmp_path):
    # Si CENTINELA_AGENT_GROUP apunta a grupo inexistente -> RuntimeError
    # AL USAR el puente (no en import: el resto de la CLI sigue funcionando).
    monkeypatch.setenv("CENTINELA_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("CENTINELA_AGENT_GROUP", "grupo_inexistente_xyz")
    import centinela.agent_bridge as ab

    importlib.reload(ab)
    from centinela.engine import Finding

    f = Finding(ts=1.0, severity="high", kind="posible_c2", summary="x",
                detail="", raw="", pid=None, remote_ip="1.2.3.4")
    with pytest.raises(RuntimeError):
        ab.write_notify(f)


def test_no_group_is_personal_mode(monkeypatch, tmp_path):
    # Sin CENTINELA_AGENT_GROUP -> modo personal (0o700/0o600), sin error.
    monkeypatch.delenv("CENTINELA_AGENT_GROUP", raising=False)
    monkeypatch.setenv("CENTINELA_STATE_DIR", str(tmp_path))
    import centinela.agent_bridge as ab

    importlib.reload(ab)
    assert ab.AGENT_GROUP == ""
    assert ab._DIR_MODE == 0o700
    assert ab._FILE_MODE == 0o600
