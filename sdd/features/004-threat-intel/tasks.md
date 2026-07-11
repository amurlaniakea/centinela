---
feature: 004-threat-intel
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base]
---

# Tasks — Fase 4: Threat Intelligence (híbrido)

## Checklist atómico
### Preparación
- [x] T1: `threat_intel.py` con `load_iocs`, `match_ip`, y stub `ThreatIntelFeed`. DONE
- [x] T2: `data/ioc.yaml` con IOCs offline de ejemplo. DONE
- [x] T3: `evaluate(..., iocs)` eleva `posible_c2` a `high` si `remote_ip` coincide. DONE

### Calidad
- [x] T4: `test_threat_intel.py` — match, elevación a high, sin elevación, stub. DONE
- [x] T5: `pytest tests/ -q` -> 52 passed (AC4). DONE
- [x] T6: `py_compile` limpio (AC4). DONE

### Verificación funcional
- [x] T7: `scan --threat-intel` eleva conexión a IP listada a high (AC1, test). DONE
- [x] T8: sin IOC, severidad se mantiene (AC2, test). DONE
- [x] T9: `data/ioc.yaml` carga offline (AC3, host). DONE
- [x] T10: feed online es stub y está desactivado (AC5, test). DONE

## Definición de "Done"
- IOCs offline elevan hallazgos conocidos a high. DONE
- Feed online es opt-in y stub. DONE
- Tests aislados pasan. DONE
