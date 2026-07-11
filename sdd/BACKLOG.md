---
titulo: Backlog consolidado de Centinela
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
actualizado: 2026-07-11
---

# Backlog consolidado de Centinela

Registro único de deuda técnica / pendientes / incidentes de auditoría.
Se actualiza al cerrar cada fase. NO borrar entradas cerradas: marcar como
`CERRADO` con la fase que lo resolvió.

## Estado por fase (auditoría externa Claude)

| Fase | Estado    | Veredicto | Notas clave |
|------|-----------|------------|-------------|
| 1    | ✅ HECHA  | Aprobada   | direction inbound, duplicación R1/R2, proc_label muerto |
| 2    | ✅ HECHA  | Aprobada   | 7 correcciones: OUTPUT/-d, quitar ss, identidad kill, campos estructurados, EOFError |
| 3    | ✅ HECHA  | Aprobada   | confirmación a ciegas, duplicación R3/baseline_change ({} y explícita) |
| 4    | ✅ HECHA  | Aprobada   | watch sin threat-intel, corchete suelto |
| 5    | ⏳        | pendiente  | Agente puente |
| 6    | ⏳        | pendiente  | Backend Windows |

## Pendientes (P = bloquea publicación / M = menor)

- **P1** (Fase 1, AC2): Prueba real de detección con Exegol (C2 simulado).
  Bloqueado: CLI de Exegol rota en este entorno (`TypeError: 'NoneType' object
  is not iterable`). Alternativa aceptada: test controlado inyectado
  (`tests/test_ac2_controlled.py`). Antes de anunciar "probado contra C2 real"
  en README final, resolver Exegol o documentar que la verificación es sintética.

- **P2** (Fase 2, AC2): Ejecución real de contención con `sudo` tocando el
  firewall del host. Cubierto por `test_apply_containment_y_executes_block`
  (mock de iptables). Pendiente de prueba end-to-end por el usuario con
  `sudo centinela contain --kind posible_c2 --yes` en entorno controlado.

- **M1** (Fase 2): `kill_proc` compara `comm` (`/proc/<pid>/comm`) que el kernel
  trunca a 15 chars (TASK_COMM_LEN) contra `expected_name`. Nombres >15 chars
  abortan la contención en falso (falla-seguro: no mata nada). Mejora futura:
  comparar con `startswith` o leer `cmdline` completo en vez de `comm`.

- **T10** (Fase 3): README de Fase 3 → RESUELTO en README principal (sección
  "Fase 3 — Línea base"). CERRADO en consolidación de Fase 4→5.

## Incidentes de auditoría resueltos (para no repetir)

- I1: `direction="inbound"` código muerto (Fase 1). → inbound evaluado primero.
- I2: R1/R2 duplicaban hallazgo (Fase 1). → R2 supersede R1.
- I3: `proc_label` código muerto (Fase 1). → eliminado.
- I4: target de contención por regex sobre texto (Fase 2). → campos
  estructurados `pid`/`remote_ip` en `Finding`.
- I5: `block_ip` usaba `INPUT -s` (no cortaba C2 saliente) (Fase 2). → `OUTPUT -d`.
- I6: `close_listener` fallback `ss` no-op silencioso (Fase 2). → solo `fuser`.
- I7: `kill_proc` sin verificar identidad (PID-reuse/TOCTOU) (Fase 2). →
  `_proc_comm` + comparación + `_PROTECTED_PIDS`.
- I8: `EOFError` no manejado en `input()` (Fase 2). → manejado en `contain`.
- I9: `baseline commit` confirmaba a ciegas (Fase 3). → muestra propuesta.
- I10: duplicación R3/`baseline_change` con base explícita (Fase 3). → R3
  suprimido si base activa.
- I11: misma duplicación vía `baseline={}` (Fase 3). → `is_active()` único.
- I12: `watch` no aplicaba threat-intel (Fase 4). → `cmd_watch` fuerza
  `args.threat_intel=True`.
- I14: **Fase 5 inicial**: `agent-poll` aplicaba `confirm:true` sin validar
  `ref_id` contra hallazgo real, y el dir `~/.centinela/agent/` no tenía
  permisos restrictivos → escalada local a sudo. → CORREGIDO: permisos 0o700/
  0o600, validación `ref_id` contra `notified.jsonl`, idempotencia con
  `consumed.jsonl`. Verificado en host (inyección de confirmación falsa
  rechazada).
- I15: **Hueco de sustitución de objetivo (Fase 5)**: `is_notified` solo probaba
  que *algún* hallazgo de ese kind existió; `cmd_agent_poll` aplicaba contra
  "el último del kind", no el hallazgo exacto del ref_id → con dos hallazgos
  del mismo kind, confirmar el primero habría bloqueado al segundo. → CORREGIDO:
  `store.notify_id` persistido en `log_event` + `get_finding_by_notify_id()` +
  `cmd_agent_poll` usa lookup por id exacto. Test `test_agent_poll_exact.py`
  confirma: confirma ref_id de A, aplica contra A (no B). Backlog menor: `cmd_notify`
  re-registra el hallazgo con notify_id además del scan original (doble fila en
  store para el mismo evento); no rompe seguridad pero infla el conteo de `status`.
  → CERRADO (I15-menor): `cmd_notify` ahora usa `store.set_notify_id(kind, id, ts)`
  que hace `UPDATE` sobre la fila existente del scan, no `INSERT` nueva. Test
  `test_i15_notify_single_row.py` confirma: tras scan+notify hay UNA sola fila
  para el hallazgo, con notify_id correcto. Verificado en host.

- I16: **Patrón SonarCloud — falsos positivos revividos en re-análisis**
  (auditoría SonarCloud 2026-07-11). Las 30 marcas `false-positive` de
  `python:S1313` (IPs hardcoded en tests, datos de prueba legítimos) se
  perdieron tras un nuevo análisis: SonarCloud genera un conjunto de issues
  nuevo con keys propios y NO transfiere automáticamente las transiciones
  salvo que reconozca el issue como "el mismo" (mismo archivo+línea+regla).
  En ese análisis concreto volvieron a 0 de por sí, así que no hizo falta
  reaplicar; pero en análisis futuros, si S1313 reaparece, re-marcar como
  false-positive vía API (`issues/do_transition` transition=falsepositive).
  Nota: no es regresión de código, es comportamiento de la plataforma.

## Decisiones de diseño confirmadas (usuario)

- D1: Linux/WSL primero; Windows Fase 6.
- D2: Contención con confirmación humana SIEMPRE; nada irreversible sin sí.
- D3: Threat-intel híbrido — offline empaquetado por defecto, feeds online
  opcionales que el usuario activa (nunca solos).
- D4: Línea base solo se guarda con confirmación humana explícita.
- D5: En `watch`, IOCs offline se aplican siempre (sin coste de red); el flag
  `--threat-intel` queda reservado para el feed online futuro.
