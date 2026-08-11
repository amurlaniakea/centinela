# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Puente de agente de Centinela (canal JSONL local, sin red).

Centinela notifica al agente de IA de la PC y recibe confirmación de contención
a través de archivos JSONL locales en ``~/.centinela/agent/``:

  * ``outbox.jsonl``     — Centinela escribe aquí los hallazgos accionables.
  * ``inbox.jsonl``      — el agente externo escribe aquí sus confirmaciones.
  * ``notified.jsonl``   — registro de ids notificados (para validar ref_id).
  * ``consumed.jsonl``   — ref_ids ya aplicados (idempotencia).

Centinela NUNCA actúa solo: solo aplica contención si el agente responde
``confirm: true`` Y el ``ref_id`` coincide con un hallazgo realmente notificado
(registrado en ``notified.jsonl``). Sin red, sin credenciales: todo inspectable
en disco, con permisos restrictivos (0o700 dir / 0o600 archivos) para que
cualquier proceso local no pueda inyectar confirmaciones falsas que Centinela
ejecutaría con sudo.

Contratos:
  * write_notify(finding, path) -> dict      (append JSON, registra id)
  * read_confirmations(path) -> list[dict]   (lee líneas JSON válidas)
  * is_notified(ref_id) -> bool              (¿ref_id fue notificado realmente?)
  * mark_consumed(ref_id)                    (registra ref_id ya aplicado)
  * is_consumed(ref_id) -> bool              (¿ya se aplicó?)
  * apply_if_confirmed(finding, confirm, dry_run) -> result|None
"""
from __future__ import annotations

import grp
import json
import os
import time
import uuid
from pathlib import Path

from centinela.containment import apply_containment

# Modo daemon: CENTINELA_STATE_DIR mueve TODO el estado (agent/, store, config)
# bajo un dir del sistema (ej. /var/lib/centinela), evitando $HOME=/ de un
# usuario de sistema (--no-create-home). Fallback: ~/.centinela (modo personal).
STATE_DIR = Path(os.environ.get("CENTINELA_STATE_DIR") or os.path.expanduser("~/.centinela"))
AGENT_DIR = STATE_DIR / "agent"
OUTBOX = AGENT_DIR / "outbox.jsonl"
INBOX = AGENT_DIR / "inbox.jsonl"
NOTIFIED = AGENT_DIR / "notified.jsonl"
CONSUMED = AGENT_DIR / "consumed.jsonl"
SCHEMA_VERSION = 1

# Modo grupo (Fase 7, daemon): CENTINELA_AGENT_GROUP define el grupo que agrupa
# al daemon y al agente de IA. Si está definida -> 0o770/0o660. Si no -> modo
# usuario personal 0o700/0o600 (sin cambios respecto a Fase 5).
# NOTA: la validación de que el grupo EXISTA se hace de forma perezosa dentro
# de _ensure_dir/_append_json (no en import), para no tumbar toda la CLI si el
# grupo falta todavía (ej. instalación a medias). Solo el puente de agente
# valida; el resto de comandos (scan, status, baseline) funcionan igual.
AGENT_GROUP = os.environ.get("CENTINELA_AGENT_GROUP") or ""

_DIR_MODE = 0o770 if AGENT_GROUP else 0o700
_FILE_MODE = 0o660 if AGENT_GROUP else 0o600


def _group_gid() -> int | None:
    """Devuelve el gid del grupo CENTINELA_AGENT_GROUP o None.

    Fallo duro: si la variable apunta a un grupo inexistente, lanza RuntimeError.
    Esto NO se evalúa en import (para no romper el resto de la CLI), sino solo
    cuando se usa el puente de agente (al escribir/crear agent/).
    """
    if not AGENT_GROUP:
        return None
    try:
        return grp.getgrnam(AGENT_GROUP).gr_gid
    except KeyError:
        raise RuntimeError(
            f"CENTINELA_AGENT_GROUP={AGENT_GROUP!r} no existe en el sistema. "
            "Crea el grupo primero (ej. groupadd --system centinela-agent) o "
            "quita la variable para usar modo usuario personal."
        )


def _ensure_dir() -> None:
    AGENT_DIR.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
    # Asegura permisos incluso si ya existía con umask permisivo.
    try:
        os.chmod(AGENT_DIR, _DIR_MODE)
        gid = _group_gid()
        if gid is not None:
            os.chown(AGENT_DIR, -1, gid)
    except OSError:
        # "Ya existe / permiso actual ok" es aceptable; grupo inexistente ya
        # abortó arriba en _group_gid().
        pass


def _append_json(path: Path, obj: dict) -> None:
    _ensure_dir()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
        fh.flush()
    try:
        os.chmod(path, _FILE_MODE)
        gid = _group_gid()
        if gid is not None:
            os.chown(path, -1, gid)
    except OSError:
        pass


def write_notify(finding, path: Path = OUTBOX) -> dict:
    """Escribe un hallazgo accionable en outbox.jsonl y registra su id.

    Centinela NO actúa; espera confirmación del agente en inbox.jsonl con un
    ref_id que coincida con este id.
    """
    msg = {
        "schema_version": SCHEMA_VERSION,
        "id": uuid.uuid4().hex,
        "ts": time.time(),
        "kind": finding.kind,
        "severity": finding.severity,
        "summary": finding.summary,
        "pid": finding.pid,
        "remote_ip": finding.remote_ip,
    }
    _append_json(path, msg)
    # Registra el id para validar luego la confirmación (ref_id).
    _append_json(NOTIFIED, {"id": msg["id"], "kind": finding.kind})
    return msg


def read_confirmations(path: Path = INBOX) -> list[dict]:
    """Lee las confirmaciones del agente desde inbox.jsonl.

    Cada línea: {"schema_version":1, "ref_id":<id>, "confirm":bool}.
    Ignora líneas inválidas (no rompe el parseo del resto).
    """
    if not path.exists():
        return []
    out: list[dict] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "confirm" in obj and "ref_id" in obj:
                out.append(obj)
    return out


def is_notified(ref_id: str | None) -> bool:
    """True si ref_id corresponde a un hallazgo realmente notificado."""
    if not ref_id or not NOTIFIED.exists():
        return False
    with open(NOTIFIED, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") == ref_id:
                return True
    return False


def mark_consumed(ref_id: str) -> None:
    """Registra ref_id como ya aplicado (idempotencia)."""
    _append_json(CONSUMED, {"ref_id": ref_id, "ts": time.time()})


def is_consumed(ref_id: str | None) -> bool:
    """True si ref_id ya fue aplicado (no reaplicar)."""
    if not ref_id or not CONSUMED.exists():
        return False
    with open(CONSUMED, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("ref_id") == ref_id:
                return True
    return False


def apply_if_confirmed(finding, confirm: dict | None, dry_run: bool = False):
    """Aplica contención SOLO si confirm['confirm'] es True Y ref_id es válido.

    Validación anti-falsificación:
      * ``confirm`` debe traer ``ref_id``.
      * ``ref_id`` debe existir en el registro de notificados (is_notified).
      * ``ref_id`` no debe haberse aplicado ya (is_consumed).
    Sin estas tres condiciones, devuelve None (no actúa). Nada de red.
    """
    if not confirm or not confirm.get("confirm"):
        return None
    ref_id = confirm.get("ref_id")
    if not is_notified(ref_id):
        # Confirmación para un hallazgo que nunca notificamos: rechazar.
        # Sin esto, cualquier proceso local podría inyectar {"confirm":true}
        # y Centinela (con sudo) actuaría sin aprobación real del agente.
        return None
    if is_consumed(ref_id):
        # Ya aplicado: no reaplicar (idempotencia).
        return None
    result = apply_containment(finding, yes=True, dry_run=dry_run)
    if result is not None and ref_id is not None:
        mark_consumed(ref_id)
    return result
