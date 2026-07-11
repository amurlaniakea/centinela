---
feature: 005-agente-puente
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base, 004-threat-intel]
---

# Plan — Fase 5: Agente puente (canal JSONL local)

## Enfoque
Nuevo módulo `agent_bridge.py`: escribe hallazgos en `outbox.jsonl` y lee
confirmaciones de `inbox.jsonl`. CLI: `notify` (escribe) y `agent-poll` (lee y
aplica si `confirm: true`). Sin red, sin credenciales.

## Estructura
```
src/centinela/
  agent_bridge.py      # write_notify(), read_confirmations(), apply_if_confirmed()
tests/
  test_agent_bridge.py # escritura/lectura/confirmación/no-acción
```

## Contratos
- `write_notify(finding, path)` — append JSON con schema_version/id/ts/kind/
  severity/summary/pid/remote_ip.
- `read_confirmations(path)` -> list[dict] — lee líneas JSON de inbox.
- `apply_if_confirmed(finding, confirm) -> result|None` — si confirm True,
  llama apply_containment(f, yes=True); si no, None.
- Mensaje de confirmación: {"schema_version":1,"ref_id":<id>,"confirm":true}

## Testing
- Unit: write produce JSON válido; read parsea; confirm true aplica (mock
  apply_containment); confirm false/no no aplica.

## Orden
1. `agent_bridge.py`.
2. CLI `notify` + `agent-poll`.
3. Tests T1-T4.
4. Integración + AC1-AC5.

## Riesgos
- Append concurrente: usar open(..., "a") + flush; suficiente para un agente
  local secuencial. Concurrencia alta es Fase 5+.
