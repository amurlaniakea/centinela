# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Carga de configuración de Centinela desde ~/.centinela/config.yaml.

Versión definitiva (Builder A). Cumple el contrato del plan.md / spec.md:
load_config() -> dict con defaults; ensure_dirs() crea directorios.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

STATE_DIR = Path(os.environ.get("CENTINELA_STATE_DIR") or os.path.expanduser("~/.centinela"))

DEFAULT_CONFIG: dict = {
    "interval": 5,          # segundos entre escaneos en `watch`
    "log_level": "INFO",
    "threat_intel_online": False,
    "baseline_dir": str(STATE_DIR / "baseline"),
}

CONFIG_DIR = STATE_DIR
CONFIG_PATH = CONFIG_DIR / "config.yaml"


def load_config() -> dict:
    """Carga config.yaml; crea el directorio y los defaults si no existe."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            return {**DEFAULT_CONFIG, **data}
        except (OSError, yaml.YAMLError):
            return dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
            yaml.safe_dump(DEFAULT_CONFIG, fh)
    except OSError:
        pass
    return dict(DEFAULT_CONFIG)


def ensure_dirs() -> None:
    """Crea el directorio de config y el baseline_dir expandido."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    baseline = Path(os.path.expanduser(DEFAULT_CONFIG["baseline_dir"]))
    baseline.mkdir(parents=True, exist_ok=True)


def get_config() -> dict:
    return load_config()
