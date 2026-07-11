---
feature: 003-linea-base
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano]
---

# Tasks — Fase 3: Línea base (baseline)

## Checklist atómico
### Preparación
- [x] T1: `baseline.py` con `load`/`save`/`propose`/`suppresses`/`diff`. DONE
- [x] T2: CLI `learn` (propone), `baseline commit` (confirmación), `baseline show`. DONE

### Calidad
- [x] T3: `tests/test_baseline.py` — load/save round-trip, propose, suppresses,
      diff, scan suprime conocido. DONE
- [x] T4: `pytest tests/ -q` -> 40 passed (AC5). DONE
- [x] T5: `py_compile` limpio (AC6). DONE

### Verificación funcional
- [x] T6: `learn` propone y NO escribe sin confirmación (AC1). DONE (host)
- [x] T7: `baseline commit` con `y` escribe; con `n` no (AC2). DONE (host)
- [x] T8: `baseline show` imprime la base (AC3). DONE (host)
- [x] T9: proceso en `known_processes` no genera R3 (AC4). DONE (host)
- [ ] T10: README Fase 3. PENDIENTE

## Definición de "Done"
- Base persistida tras confirmación, editable a mano. DONE
- `evaluate` suprime conocidos. DONE
- Tests aislados pasan. DONE
