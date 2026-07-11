---
feature: 005-agente-puente
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base, 004-threat-intel]
---

# Spec — Fase 5: Agente puente (canal JSONL local)

## Objetivo
Que Centinela notifique al agente de IA de la PC y reciba confirmación de
contención a través de un canal SIN RED y SIN CREDENCIALES: archivos JSONL
locales en `~/.centinela/agent/`. Centinela escribe eventos/hallazgos en
`outbox.jsonl`; el agente externo (que corre en la PC) los lee, decide y
escribe su respuesta en `inbox.jsonl`. Centinela la lee y actúa SOLO si dice
`confirm: true`. Nada de red, nada de secretos: todo inspectable en disco.

## Decisiones de diseño (confirmadas por usuario)
- D5.1: Canal = archivos locales JSONL. Sin HTTP, sin MCP, sin red.
- D5.2: Centinela NUNCA actúa solo. La contención solo se aplica si el agente
  responde `confirm: true` en `inbox.jsonl`. Igual que la regla de confirmación
  humana (Fase 2): nada irreversible sin sí.
- D5.3: El módulo `agent_bridge.py` escribe/lee JSONL de forma atómica
  (append + flush; lectura por línea). No borra mensajes ya procesados sin
  marcarlos (para auditoría).
- D5.4: Formato de mensaje documentado y versionado (`schema_version`).

## Requisitos funcionales
- RF1: `centinela notify` escribe un hallazgo accionable en `outbox.jsonl`.
- RF2: `centinela agent-poll` lee `inbox.jsonl` y, si `confirm: true`, aplica
  contención vía `apply_containment` (igual flujo que `contain --yes` pero
  disparado por el agente).
- RF3: Los mensajes llevan `schema_version`, `id`, `ts`, `kind`, `severity`,
  `summary`, y para confirmación: `id` (referencia) + `confirm` (bool).
- RF4: Sin respuesta del agente, Centinela no hace nada (no expira ni asume).

## Criterios de aceptación
- AC1: `notify` escribe JSON válido en `outbox.jsonl` (test con tmp_path).
- AC2: `agent-poll` con `confirm: true` aplica contención; con `false`/`none`, no.
- AC3: El agente no puede hacer Centinela actuar sin `confirm: true` explícito.
- AC4: `py_compile` limpio; tests pasan.
- AC5: Sin red: el módulo no abre sockets ni hace requests.

## Pendientes arrastrados
- P1/P2/M1/T10: ver `sdd/BACKLOG.md`.

## Riesgos
- Agente malicioso escribe `confirm: true` → Centinela contiene. Mitigado: el
  agente corre en LA PC del usuario (confianza local); además la contención
  sigue requiriendo sudo. El riesgo es igual al de `contain --yes` manual.
- outbox crece sin límite. Mitigado: rotación opcional en Fase 5+ (no bloquea).
