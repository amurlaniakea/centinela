# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Explicación de hallazgos en lenguaje plano (español claro).

``explain(finding)`` convierte un ``Finding`` técnico en un texto que cualquier
usuario entiende: qué pasó, por qué importa y qué puede hacer.
"""
from __future__ import annotations

from centinela.engine import Finding

_TEMPLATES = {
    "posible_c2": (
        "Centinela vio una conexión activa y establecida que sale hacia una "
        "dirección de Internet. Esto puede ser normal (tu navegador, una "
        "actualización), pero si no reconoces la conexión, podría ser un "
        "programa comunicándose con un servidor de control (lo que llamamos "
        "'C2') o filtrando datos. Revisa el proceso y, si no confías, puedes "
        "bloquear la IP o cerrar el programa con 'centinela contain'."
    ),
    "conexion_salida": (
        "Centinela detectó tráfico de salida hacia Internet. Por sí solo no es "
        "peligroso: casi cualquier app se conecta a servidores externos. Solo "
        "revísalo si no esperabas esa conexión o va a una dirección extraña."
    ),
    "proc_red_nuevo": (
        "Centinela vio un programa usando la red que no estaba en tu lista de "
        "procesos conocidos (aún no tienes una línea base configurada). No "
        "significa que sea malo, pero conviene saber qué es. Si lo reconoces, "
        "puedes marcarlo como conocido para dejar de recibir avisos."
    ),
}


def explain(f: Finding) -> str:
    """Devuelve una explicación en español claro del hallazgo."""
    base = _TEMPLATES.get(
        f.kind,
        "Centinela encontró una actividad que no pudo clasificar del todo. "
        "Revisa los detalles técnicos si quieres profundizar.",
    )
    header = (
        f"[{f.severity.upper()}] {f.summary}\n"
        f"{'-' * 60}\n"
    )
    detail = f"\nDetalle técnico: {f.detail}"
    return header + base + detail
