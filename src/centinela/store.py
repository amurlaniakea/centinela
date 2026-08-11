# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Almacén SQLite de eventos/hallazgos de Centinela.

Versión definitiva (reconstruida a spec tras conflicto de concurrencia de
los builders, y consolidada para NO duplicar la dataclass Finding).
La dataclass ``Finding`` es ÚNICA y vive en ``engine.py``; aquí se importa.
Campos persistidos: id, ts, severity, kind, summary, detail, pid, remote_ip,
proc (nombre del proceso resuelto desde /proc/<pid>/comm; truncado a 15 chars,
ver M1), notify_id (raw no se persiste, según contrato del spec.md;
pid/remote_ip/proc son estructurados para la contención y el watch, no se
re-parsean del texto).
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .engine import Finding

STATE_DIR = Path(os.environ.get("CENTINELA_STATE_DIR") or os.path.expanduser("~/.centinela"))
STORE_DIR = STATE_DIR
STORE_PATH = STORE_DIR / "store.db"


def init_store() -> None:
    """Crea la tabla events si no existe y aplica migraciones idempotentes.

    Las columnas pid/remote_ip/notify_id/proc se añaden solo si faltan, para
    soportar upgrades desde esquemas de fases anteriores sin perder datos.
    """
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(STORE_PATH))
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,
                severity TEXT,
                kind TEXT,
                summary TEXT,
                detail TEXT,
                pid INTEGER,
                remote_ip TEXT,
                notify_id TEXT
            )"""
        )
        # Migración idempotente: si la tabla ya existía sin pid/remote_ip/notify_id
        # (esquema de Fases 1-4), las añadimos. Si ya existen, el ALTER falla
        # y lo ignoramos.
        cols = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        if "pid" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN pid INTEGER")
        if "remote_ip" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN remote_ip TEXT")
        if "notify_id" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN notify_id TEXT")
        if "proc" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN proc TEXT")
        conn.commit()
    finally:
        conn.close()


def log_event(f: "Finding", notify_id: str | None = None) -> None:
    # Resuelve el nombre del proceso desde /proc/<pid>/comm para enriquecer el
    # hallazgo (permite filtros de watch por proceso, no solo por IP). comm
    # esta truncado a 15 chars por el kernel (TASK_COMM_LEN), igual que la
    # limitacion M1 de kill_proc: es una senal debil, no exe/cmdline completo.
    # Fallback None si el pid no existe ya o no se puede leer (no rompe el log).
    proc_name = None
    if f.pid:
        try:
            proc_name = (
                Path(f"/proc/{f.pid}/comm").read_text().strip() or None
            )
        except OSError:
            proc_name = None
    conn = sqlite3.connect(str(STORE_PATH))
    try:
        conn.execute(
            "INSERT INTO events (ts, severity, kind, summary, detail, pid, "
            "remote_ip, notify_id, proc) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (f.ts, f.severity, f.kind, f.summary, f.detail, f.pid,
             f.remote_ip, notify_id, proc_name),
        )
        conn.commit()
    finally:
        conn.close()


def set_notify_id(kind: str, notify_id: str, ts: float | None = None) -> None:
    """Actualiza la fila existente del hallazgo (no inserta una segunda).

    I15: cmd_notify debe marcar con notify_id la fila que ya escribió _do_scan
    durante el scan, no crear una duplicada. Si ts se pasa, se usa para fijar
    la fila exacta; si no, se actualiza la más reciente de ese kind (la que
    devolvería get_last_finding_by_kind).
    """
    conn = sqlite3.connect(str(STORE_PATH))
    try:
        if ts is not None:
            conn.execute(
                "UPDATE events SET notify_id = ? WHERE kind = ? AND ts = ?",
                (notify_id, kind, ts),
            )
        else:
            conn.execute(
                "UPDATE events SET notify_id = ? WHERE kind = ? "
                "AND ts = (SELECT MAX(ts) FROM events WHERE kind = ?)",
                (notify_id, kind, kind),
            )
        conn.commit()
    finally:
        conn.close()


def get_finding_by_notify_id(notify_id: str) -> "dict | None":
    """Devuelve el hallazgo EXACTO con ese notify_id, o None.

    Esto es lo que cierra el hueco de Fase 5: la contención se aplica contra
    el hallazgo que el agente vio y aprobó (id exacto), no contra 'el último
    del kind' (que podría ser un hallazgo distinto del mismo tipo).
    """
    conn = sqlite3.connect(str(STORE_PATH))
    try:
        cur = conn.execute(
            "SELECT ts, severity, kind, summary, detail, pid, remote_ip, proc FROM events "
            "WHERE notify_id = ? ORDER BY ts DESC LIMIT 1",
            (notify_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return {
            "ts": row[0],
            "severity": row[1],
            "kind": row[2],
            "summary": row[3],
            "detail": row[4],
            "pid": row[5],
            "remote_ip": row[6],
            "proc": row[7],
        }
    finally:
        conn.close()


def get_last_scan() -> "dict | None":
    """Devuelve {'ts': float, 'n_events': int} del último escaneo o None."""
    conn = sqlite3.connect(str(STORE_PATH))
    try:
        cur = conn.execute("SELECT MAX(ts), COUNT(*) FROM events")
        row = cur.fetchone()
        if not row or row[1] == 0 or row[0] is None:
            return None
        return {"ts": row[0], "n_events": row[1]}
    finally:
        conn.close()


def get_last_finding_by_kind(kind: str) -> "dict | None":
    """Devuelve el último evento del tipo ``kind`` (con pid/remote_ip) o None."""
    conn = sqlite3.connect(str(STORE_PATH))
    try:
        cur = conn.execute(
            "SELECT ts, severity, kind, summary, detail, pid, remote_ip, proc FROM events "
            "WHERE kind = ? ORDER BY ts DESC LIMIT 1",
            (kind,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return {
            "ts": row[0],
            "severity": row[1],
            "kind": row[2],
            "summary": row[3],
            "detail": row[4],
            "pid": row[5],
            "remote_ip": row[6],
            "proc": row[7],
        }
    finally:
        conn.close()
