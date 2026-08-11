# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Sensores de red y procesos de Centinela.

Exporta las funciones de recolección de puertos en escucha, conexiones
de red y procesos del sistema, junto con sus dataclasses asociadas.
"""

from .net import (
    ConnInfo,
    PortInfo,
    collect_connections,
    collect_listening_ports,
)
from .proc import (
    ProcInfo,
    collect_processes,
)

__all__ = [
    "PortInfo",
    "ConnInfo",
    "collect_listening_ports",
    "collect_connections",
    "ProcInfo",
    "collect_processes",
]
