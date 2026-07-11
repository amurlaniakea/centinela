---
feature: 005-agente-puente
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base, 004-threat-intel]
---

# Tasks — Fase 5: Agente puente (canal JSONL local)

## Checklist atómico
### Preparación
- [x] T1: `agent_bridge.py` con `write_notify`, `read_confirmations`,
      `apply_if_confirmed`. Sin red. DONE
- [x] T2: CLI `notify` + `agent-poll` (dry-run). DONE
- [x] T1b: Permisos 0o700 dir / 0o600 archivos en agent/. DONE (I14)
- [x] T1c: Validación ref_id contra registro de notificados (anti-falsificación). DONE (I14)
- [x] T1d: Idempotencia (registro consumed.jsonl). DONE (I14)

- [x] T1e: Cadena EXACTA ref_id -> hallazgo (store.notify_id + get_finding_by_notify_id + cmd_agent_poll usa lookup por id). Cierra hueco de sustituir objetivo. DONE (I15)
- [x] T3b: `test_agent_poll_exact.py` — dos hallazgos distintos, confirma ref_id de A, aplica contra A no B. DONE

### Calidad
- [x] T3: `test_agent_bridge.py` — permisos, ref_id rechazado, aceptado,
      idempotencia, sin red. DONE
- [x] T4: `pytest tests/ -q` -> 62 passed (AC4). DONE
- [x] T5: `py_compile` limpio (AC4). DONE

### Verificación funcional
- [x] T6: `notify` escribe en outbox.jsonl (AC1). DONE (host)
- [x] T7: `agent-poll` aplica con confirm válido; rechaza ref_id falso (AC2/AC3). DONE (host + test)
- [x] T8: grep sockets/requests en agent_bridge.py -> vacío (AC5). DONE (host)
- [x] T9: Permisos 700/600 en host. DONE (host)
- [x] T10: Inyección de confirmación falsa rechazada en host. DONE (host)

## Definición de "Done"
- Canal JSONL local sin red. DONE
- Centinela no actúa sin confirm:true Y ref_id válido. DONE
- Permisos restrictivos. DONE
- Tests aislados pasan. DONE
