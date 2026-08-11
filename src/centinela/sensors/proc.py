# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Sensor de procesos de Centinela.

Lee /proc/[0-9]*/{stat,comm,cmdline} para enumerar los procesos del
sistema. No requiere root; omite los procesos a los que no se pueda
acceder (permisos, desaparecieron entre el listado y la lectura, etc.).

El cruce con la red (has_net) lo realiza el engine/cli, por lo que por
defecto se entrega ``has_net=False``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_PROC_PATH = Path("/proc")


@dataclass
class ProcInfo:
    pid: int
    name: str
    ppid: int
    cmdline: str
    has_net: bool = False


def collect_processes() -> list[ProcInfo]:
    """Enumera los procesos leyendo /proc.

    Omite silenciosamente cualquier /proc/PID que no se pueda leer.
    """
    results: list[ProcInfo] = []
    if not os.path.isdir(_PROC_PATH):
        return results

    try:
        entries = os.listdir(_PROC_PATH)
    except OSError:
        return results

    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        proc_dir = _PROC_PATH / entry

        try:
            # name: de /proc/PID/comm (sin salto de línea final)
            with open(proc_dir / "comm", "r", encoding="utf-8", errors="replace") as fh:
                name = fh.read().strip()

            # ppid: campo 4 de /proc/PID/stat (los campos 2 y último pueden
            # contener paréntesis, por eso contamos desde el final hacia atrás).
            with open(proc_dir / "stat", "r", encoding="utf-8", errors="replace") as fh:
                stat_line = fh.read()
            # El nombre del proceso va entre paréntesis y puede contener espacios.
            # Buscamos el último ')' para ignorar lo que haya dentro.
            last_paren = stat_line.rfind(")")
            if last_paren == -1:
                continue
            after = stat_line[last_paren + 1:].split()
            if len(after) < 3:
                continue
            # after[0]=state, after[1]=ppid, after[2]=pgrp ...
            ppid = int(after[1])

            # cmdline: null-separated -> unido por espacios
            with open(proc_dir / "cmdline", "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            if raw:
                cmdline = " ".join(raw.split("\x00"))
                # El split puede dejar un elemento vacío final; lo limpiamos.
                cmdline = cmdline.strip()
            else:
                cmdline = ""

            results.append(
                ProcInfo(pid=pid, name=name, ppid=ppid, cmdline=cmdline, has_net=False)
            )
        except (OSError, ValueError, IndexError):
            # Proceso desapareció o sin permisos: lo omitimos.
            continue

    return results
