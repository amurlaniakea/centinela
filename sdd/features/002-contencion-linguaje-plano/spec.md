---
feature: 002-contencion-linguaje-plano
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core]
---

# Spec — Fase 2: Contención con confirmación + lenguaje plano

## Objetivo
Añadir a Centinela la capacidad de **contener** una amenaza detectada (bloquear IP,
matar proceso, cerrar puerto escuchando) MEDIANTE confirmación humana explícita. Nunca
se aplica contención de forma irreversible sin un sí del usuario. Además, traducir los
hallazgos técnicos a **lenguaje plano** que cualquier usuario entienda.

## Decisiones de diseño (confirmadas por usuario)
- D2.1: Centinela correrá con **sudo** desde Fase 2 (necesario para bloquear IP / matar
  proceso / cerrar listener). Esto resuelve R3 (ya no hay process=None por falta de
  privilegios en el caso con sudo). Sin sudo sigue funcionando en modo "solo alerta".
- D2.2: **Contención siempre con confirmación humana.** Ninguna acción destructiva se
  ejecuta sin un sí explícito del usuario (tecla/flag). No hay modo "auto-bloqueo"
  silencioso en Fase 2. (Regla #2 del usuario: contención con confirmación, nunca
  irreversible sin sí.)
- D2.3: Las acciones de contención son **revertibles** cuando el SO lo permite (p.ej.
  desbloquear IP, reanudar proceso). Se muestra cómo revertir tras cada acción.

## Requisitos funcionales
- RF1: `centinela contain <finding_id>` presenta en lenguaje plano qué pasa y pide
  confirmación (`y`/`n`). Solo si `y`, ejecuta.
- RF2: Acciones de contención soportadas (con sudo): bloquear IP (iptables/nft), matar
  proceso (kill), cerrar puerto escuchando (ss/kill del listener).
- RF3: Tras contener, se registra en SQLite (`containment_log`) la acción, quién/qué, y
  cómo revertir.
- RF4: Modo lenguaje plano: `centinela explain <finding_id>` explica el hallazgo en
  español claro (qué es, por qué importa, qué hacer).
- RF5: `centinela watch` (de Fase 1) ampliado: al detectar hallazgo medium/high, NO actúa
  solo; muestra alerta en lenguaje plano y ofrece `contain` interactivo.

## Criterios de aceptación
- AC1: `contain` sobre un finding pide confirmación y NO ejecuta nada si se responde `n`
  (verificable con stdin simulado).
- AC2: `contain` con `y` ejecuta la acción (bloqueo IP real en entorno de prueba aislado)
  y la registra en SQLite.
- AC3: `explain` produce texto en español legible sin jerga, para un finding dado.
- AC4: Toda acción destructiva tiene su método de reversión documentado en la salida.
- AC5: Tests unitarios de `containment.py` (dry-run / confirmación / reversión) pasan.
- AC6: `py_compile` limpio de todo el paquete.

## Pendientes arrastrados
- P1 (de Fase 1): AC2 real con Exegol pendiente; documentar en README final que la
  verificación C2 es sintética si no se resuelve.
- P2 (de Fase 1): resuelto aquí (sudo).

## Riesgos
- Matar proceso o bloquear IP sin sudo falla → manejar permiso faltante con mensaje claro.
- iptables puede no existir (nftables) → detectar backend disponible.
- Acción irreversible accidental → confirmación obligatoria + dry-run por defecto.
