# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests de explain (lenguaje plano)."""
from __future__ import annotations

from centinela.engine import Finding
from centinela.explain import explain


def _f(kind: str, summary: str = "", detail: str = "") -> Finding:
    return Finding(
        ts=1.0, severity="medium", kind=kind, summary=summary, detail=detail, raw=""
    )


def test_explain_posible_c2_legible():
    f = _f("posible_c2", summary="Conexión ESTABLISHED saliente", detail="remote=1.2.3.4:443")
    out = explain(f)
    assert isinstance(out, str), "explain() debe devolver str"
    assert len(out) > 40, "la explicación debe ser detallada"
    # debe estar en español y sin jerga críptica excesiva
    assert "conexión" in out.lower()


def test_explain_proc_red_nuevo_legible():
    f = _f("proc_red_nuevo", summary="Proceso raro", detail="cmdline=raro")
    out = explain(f)
    assert "proceso" in out.lower()


def test_explain_unknown_kind_still_returns_text():
    f = _f("otro_tipo", summary="raro", detail="x")
    out = explain(f)
    assert len(out) > 0
