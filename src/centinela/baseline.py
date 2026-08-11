# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Línea base (baseline) de Centinela.

Aprende lo que es "normal" en la máquina (procesos con red conocidos, puertos
en escucha conocidos) y lo persiste en ``~/.centinela/baseline.yaml``. La base
solo se guarda tras confirmación humana explícita (ver ``commit`` en la CLI).

Contratos:
  * load() -> dict                (lee baseline.yaml o {})
  * save(b) -> None               (escribe YAML; SOLO tras confirmación)
  * propose(procs, ports) -> dict   (propone known_processes/known_ports)
  * suppresses(b, proc_name) -> bool       (True si el proceso está en la base)
  * diff(b, procs) -> list[str]            (cambios vs la base: nuevos/desaparecidos)
"""
from __future__ import annotations

import yaml

from centinela.config import CONFIG_DIR

BASE_PATH = CONFIG_DIR / "baseline.yaml"


def load() -> dict:
    """Lee baseline.yaml. Si no existe o está corrupto, devuelve {} con aviso."""
    if not BASE_PATH.exists():
        return {}
    try:
        with open(BASE_PATH) as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            raise ValueError("baseline.yaml no es un dict")
        data.setdefault("known_processes", {})
        data.setdefault("known_ports", {})
        return data
    except (OSError, yaml.YAMLError, ValueError) as e:
        print(f"[aviso] baseline.yaml ilegible ({e}); usando base vacía.")
        return {}


def save(b: dict) -> None:
    """Escribe baseline.yaml. El llamador debe haber confirmado antes."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(BASE_PATH, "w") as fh:
        yaml.safe_dump(b, fh, sort_keys=False, allow_unicode=True)


def propose(procs, ports) -> dict:
    """Propone una base desde el estado actual.

    known_processes: mapa nombre -> puerto/pids visto (de procs con red).
    known_ports: mapa puerto -> proto (de puertos en escucha).
    """
    known_processes: dict[str, list] = {}
    for p in procs:
        if getattr(p, "has_net", False):
            known_processes.setdefault(p.name, []).append(p.pid)

    known_ports: dict[int, str] = {}
    for p in ports:
        known_ports[p.port] = p.proto

    return {"known_processes": known_processes, "known_ports": known_ports}


def suppresses(b: dict, proc_name: str) -> bool:
    """True si el proceso está en la base de conocidos."""
    return proc_name in (b.get("known_processes") or {})


def is_active(b: dict | None) -> bool:
    """Criterio ÚNICO de '¿hay una línea base activa?'.

    ``{}`` (sin archivo / recién instalado) NO es una base activa: es la
    ausencia de base. Solo cuenta como activa si tiene known_processes o
    known_ports con contenido. TANTO ``evaluate`` (R3) como ``diff``
    (baseline_change) deben usar esta función para no divergir y duplicar
    hallazgos. Ver bug de duplicación con baseline={} (2026-07-11).
    """
    if not isinstance(b, dict):
        return False
    return bool(b.get("known_processes")) or bool(b.get("known_ports"))


def diff(b: dict, procs) -> list[str]:
    """Detecta cambios respecto a la línea base.

    Si la base NO está activa (``is_active`` es False, p.ej. {} recién
    instalado), devuelve []: no hay noción de "cambio" contra una base
    inexistente, y la señal de proceso desconocido la cubre R3. Esto evita
    el doble hallazgo (R3 + baseline_change) en la ruta baseline={}.
    """
    if not is_active(b):
        return []
    known = set((b.get("known_processes") or {}).keys())
    current = {p.name for p in procs if getattr(p, "has_net", False)}
    changes: list[str] = []
    for name in known - current:
        changes.append(f"proceso conocido ausente: {name}")
    for name in current - known:
        changes.append(f"proceso nuevo con red: {name}")
    return changes
