---
feature: 003-linea-base
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano]
---

# Plan — Fase 3: Línea base (baseline)

## Enfoque
Nuevo módulo `baseline.py` que carga/guarda `~/.centinela/baseline.yaml`
(``known_processes``, ``known_ports``). `learn` propone la base desde el estado
actual; `commit` la persiste tras confirmación. `evaluate` ya acepta `baseline`
y suprime R3 para procesos conocidos; Fase 3 amplía a puertos y añade detección
de "cambio de línea base".

## Estructura
```
src/centinela/
  baseline.py           # load/save/propose/suppress + cambio de base
  cli.py                # + learn, baseline commit/show
tests/
  test_baseline.py      # load/save/propose/suppress/cambio
```

## Contratos
- `baseline.load() -> dict` — lee `baseline.yaml` o devuelve `{}`.
- `baseline.save(b: dict) -> None` — escribe YAML (solo tras confirmación).
- `baseline.propose(conns, procs, ports) -> dict` — propone `known_processes`
  (de procs con red) y `known_ports` (de ports en escucha).
- `baseline.suppresses(b, proc_name) -> bool` — True si el proceso está en la base.
- `evaluate(conns, procs, baseline)` ya suprime R3 para `baseline['known_processes']`
  (Fase 1). Fase 3: también para `known_ports` si se implementa supresión de
  puertos, y emite hallazgo `baseline_change` cuando un proceso conocido desaparece
  o aparece uno nuevo no conocido (además del R3 normal).

## Testing
- Unit: `save`/`load` round-trip con `tmp_path`; `propose` extrae nombres de un
  fixture; `suppresses` True/False según la base; `baseline_change` cuando la base
  difiere del escaneo.

## Orden de implementación
1. `baseline.py` (load/save/propose/suppress/cambio).
2. CLI `learn`, `baseline commit` (confirmación), `baseline show`.
3. Tests T1-T4.
4. Integración + AC1-AC6.

## Riesgos y mitigaciones
- YAML escrito sin confirmación → `commit` solo escribe con `y`.
- Base corrupta → `load` captura error y devuelve `{}` con aviso.
