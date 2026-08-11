# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Threat intelligence de Centinela (híbrido).

Por defecto: IOCs OFFLINE empaquetados en ``data/ioc.yaml`` (sin red saliente).
Feeds ONLINE son OPCIONALES y el usuario los activa explícitamente; en Fase 4
solo existe el contrato/stub ``ThreatIntelFeed`` (no hace red real).

Contratos:
  * load_iocs() -> dict          (lee data/ioc.yaml, offline)
  * match_ip(ip, iocs) -> dict|None   (IOC que coincide con la IP, o None)
  * ThreatIntelFeed (stub)       (feed online opcional, desactivado por defecto)
"""
from __future__ import annotations

from pathlib import Path

import yaml

DATA_DIR = Path(__file__).resolve().parent / "data"
IOC_PATH = DATA_DIR / "ioc.yaml"


def load_iocs() -> dict:
    """Carga IOCs offline desde data/ioc.yaml. Sin red. {} si falla/inexistente."""
    if not IOC_PATH.exists():
        return {}
    try:
        with open(IOC_PATH) as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            raise ValueError("ioc.yaml no es un dict")
        return data
    except (OSError, yaml.YAMLError, ValueError) as e:
        print(f"[aviso] ioc.yaml ilegible ({e}); sin threat-intel.")
        return {}


def match_ip(ip: str, iocs: dict) -> dict | None:
    """Devuelve el IOC que coincide con la IP, o None.

    Busca en iocs['ips'] (lista de {ip, type, note}) por coincidencia exacta.
    """
    if not ip or not isinstance(iocs, dict):
        return None
    for entry in iocs.get("ips", []) or []:
        if entry.get("ip") == ip:
            return entry
    return None


class ThreatIntelFeed:
    """Contrato de feed online opcional (stub en Fase 4).

    NO hace red real. El usuario debe activarlo explícitamente (config
    ``threat_intel_online: true`` + endpoint). Fase 4+ implementa ``fetch``.
    """

    def __init__(self, endpoint: str | None = None, enabled: bool = False):
        self.endpoint = endpoint
        self.enabled = enabled

    def fetch(self) -> dict:
        """Stub: no hace red. Lanza si se usa sin implementación real."""
        if not self.enabled:
            return {}
        raise NotImplementedError(
            "ThreatIntelFeed.fetch() no implementado en Fase 4; feed online "
            "es opt-in y requiere integración con un proveedor real."
        )
