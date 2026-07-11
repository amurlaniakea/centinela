---
feature: 001-mvp-linux-core
fecha: 2026-07-11
estado: completado
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
---

# Tasks — Fase 1: Núcleo + Sensores Linux/WSL

## Veredicto de auditoría externa (Claude, 2026-07-11): APROBADA
Corrigió 3 hallazgos (bug real direction/inbound código muerto, duplicación R1/R2,
proc_label muerto) y verificó en crudo los archivos finales. Fase 1 lista para Fase 2.

## Pendientes arrastrados a Fases siguientes (NO bloquean)
- P1: AC2 real con Exegol no ejecutado (CLI Exegol rota en el entorno). Test controlado
  sintético es alternativa aceptable; antes del README final público, resolver Exegol o
  documentar explícitamente que la verificación C2 es simulada/sintética, no end-to-end.
- P2: Decisión sudo — resuelta en Fase 2: Centinela correrá con sudo (necesario para
  bloquear IP / matar proceso en contención), lo que resuelve R3 de paso.

## Checklist atómico (orden de ejecución)

### Preparación
- [ ] T1: Crear `pyproject.toml` (package-mode=false, name=centinela, deps rich+pyyaml, scripts centinela=cli:main). DONE-by: Builder A
- [ ] T2: Crear `src/centinela/__init__.py` con `__version__ = "0.1.0"`. DONE-by: Builder A
- [ ] T3: Crear `config.py` (carga ~/.centinela/config.yaml con defaults; crea dir si falta). DONE-by: Builder A

### Store
- [ ] T4: Crear `store.py`: `init_store()` crea `~/.centinela/store.db` + tabla `events(id, ts, severity, kind, summary, detail)`. `log_event(f:Finding)`. `get_last_scan() -> dict|None`. DONE-by: Builder A

### Sensores
- [ ] T5: Crear `sensors/__init__.py`. DONE-by: Builder B
- [ ] T6: `sensors/net.py`: `collect_listening_ports()` parseando `ss -tulnp`. DONE-by: Builder B
- [ ] T7: `sensors/net.py`: `collect_connections()` parseando `ss -tunp`, con is_external y direction. DONE-by: Builder B
- [ ] T8: `sensors/proc.py`: `collect_processes()` leyendo `/proc`. DONE-by: Builder B

### Motor + CLI
- [ ] T9: `engine.py`: dataclasses Finding/PortInfo/ConnInfo/ProcInfo + `evaluate()`. DONE-by: Builder C
- [ ] T10: `cli.py`: comandos `scan` (tabla rich, marca salida), `watch` (bucle), `status`. DONE-by: Builder C

### Calidad
- [ ] T11: `tests/test_net.py` (fixtures ss sintéticos). DONE-by: Coordinator
- [ ] T12: `tests/test_proc.py`. DONE-by: Coordinator
- [ ] T13: `tests/test_engine.py`. DONE-by: Coordinator
- [ ] T14: Ejecutar `pytest tests/ -q` → 0 failed (AC5). DONE-by: Coordinator
- [ ] T15: `python3 -m py_compile` de todo el paquete (AC6). DONE-by: Coordinator

### Verificación funcional (AC1-AC4)
- [ ] T16: `python3 -m centinela.cli scan` en host muestra Puertos + Conexiones con salida marcada (AC1). DONE-by: Coordinator
- [ ] T17: Simular C2 desde Exegol (`nc <ip> <port>`), re-scan; detecta sospechoso high (AC2). DONE-by: Coordinator
- [ ] T18: `sqlite3 ~/.centinela/store.db "SELECT count(*) FROM events;"` > 0 (AC3). DONE-by: Coordinator
- [ ] T19: `centinela status` muestra timestamp + conteos (AC4). DONE-by: Coordinator
- [ ] T20: Integrar revisión de auditor externo (2026-07-11): en `engine.py` bajar R2 a `medium` y reservar `high` (ver plan.md); añadir comentarios de limitación `direction` y `sin sudo` en `sensors/net.py`; reflejar limitación sudo en README de Fase 1. DONE-by: Coordinator

## Definición de "Done" por tarea
- Código importable sin error.
- Cumple el contrato de interfaz del plan.md.
- Para T11-T13: test pasa aislado.
