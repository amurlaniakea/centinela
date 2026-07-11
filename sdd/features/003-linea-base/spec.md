---
feature: 003-linea-base
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano]
---

# Spec — Fase 3: Línea base (baseline)

## Objetivo
Que Centinela aprenda lo que es "normal" en la máquina (puertos que suelen
escuchar, procesos con red conocidos) y, a partir de esa base, solo alerte las
desviaciones. Esto reduce el ruido (el KPI de mission.md es "0 falsos positivos
crónicos") y alimenta reglas futuras (Fase 4 threat-intel, combinación de señales).

## Decisiones de diseño (confirmadas por usuario)
- D3.1: La línea base se construye por **aprobación humana explícita**. Nunca se
  auto-añade un proceso/puerto a "conocido" sin que el usuario confirme. Esto es
  coherente con la regla de contención: nada irreversible/estructural sin sí.
- D3.2: La base se guarda en `~/.centinela/baseline.yaml` (lista de
  `known_processes`, `known_ports`). Editable a mano.
- D3.3: `learn` (modo aprendizaje) escanea el estado actual y propone una base;
  `commit` la guarda tras confirmación. `scan`/`evaluate` usan la base para
  suprimir lo conocido (R3 ya lo hace vía `baseline['known_processes']`).
- D3.4: Sin base, el comportamiento es el de Fase 1/2 (todo es desconocido, se
  reporta). La base es opcional y no rompe lo anterior.

## Requisitos funcionales
- RF1: `centinela learn` escanea puertos en escucha + procesos con red y propone
  `known_processes` / `known_ports` en lenguaje plano, pide confirmación.
- RF2: `centinela baseline commit` guarda la base propuesta en `baseline.yaml`
  SOLO tras confirmación (`y`). Sin confirmación, no escribe archivo.
- RF3: `centinela baseline show` muestra la base actual.
- RF4: `evaluate()` con `baseline` suprime R3 para procesos/PUERTOS conocidos.
  (R3 ya suprime procesos conocidos; Fase 3 añade supresión de puertos
  escuchando conocidos si se desea, y base de procesos persistida.)
- RF5: Si la base cambia respecto al escaneo (un proceso conocido ya no está, o
  aparece uno nuevo), se reporta como hallazgo de "cambio de línea base" (info/low),
  no como alerta alta.

## Criterios de aceptación
- AC1: `learn` propone base y NO la escribe sin confirmación.
- AC2: `baseline commit` con `y` escribe `baseline.yaml` válido; con `n` no escribe.
- AC3: `baseline show` imprime la base desde disco.
- AC4: Un proceso en `known_processes` no genera R3 (suprimido).
- AC5: Tests unitarios de baseline (load/save/propose/suppress) pasan.
- AC6: `py_compile` limpio.

## Pendientes arrastrados
- P1 (Fase 1): AC2 real con Exegol pendiente; documentar en README final.
- P2 (Fase 2): AC2 `sudo` real pendiente de prueba end-to-end por el usuario.
- M1 (Fase 2, menor): `kill_proc` compara `comm` (trunca a 15 chars) contra
  `expected_name`; nombres >15 chars abortan la contención en falso. Mejora
  futura: `startswith` o comparar contra `cmdline` completo.

## Riesgos
- Base obsoleta tras instalar software → alertas falsas. Mitigado: `learn` se
  puede re-ejecutar y `baseline commit` reescribe.
- Confirmación olvidada → ruido. Mitigado: `baseline show` para revisar.
