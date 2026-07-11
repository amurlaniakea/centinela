---
feature: 001-mvp-linux-core
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
---

# Spec — Fase 1: Núcleo + Sensores Linux/WSL (MVP)

## Objetivo
Una herramienta CLI Python (`centinela`) que corre en Linux/WSL, escanea el endpoint y detecta conexiones de red sospechosas (hincando en SALIDA externa), procesos anómalos y puertos escuchando, y muestra resultados en lenguaje claro. Sin contención aún (Fase 2), solo detección + reporte.

## Requisitos funcionales
- RF1: `centinela scan` — snapshot único: puertos escuchando + conexiones activas + procesos con red.
- RF2: `centinela watch` — bucle en segundo plano (foreground para test) que re-evalúa cada `interval` seg y emite hallazgos nuevos.
- RF3: `centinela status` — salud del último escaneo (timestamp, nº conexiones, nº hallazgos).
- RF4: Las conexiones de SALIDA a IP externa se marcan y priorizan.
| RF5: Detección de conexión C2 de prueba (simulada desde Exegol hacia IP externa) como hallazgo de severidad medium. La severidad **high** se reserva para match contra threat-intel (Fase 4) o combinación de señales (proceso desconocido + puerto no estándar + IP externa). Ver "Decisiones revisadas por auditor externo". |
- RF6: Persistencia de eventos en SQLite local (`~/.centinela/store.db`).
- RF7: Lenguaje plano en la salida (`rich`): explica QUÉ y POR QUÉ.

## Requisitos no funcionales
- RNF1: Huella de memoria del daemon < 80 MB en reposo.
- RNF2: Tiempo de escaneo < 3s en host típico.
- RNF3: Sin dependencias pesadas (no torch). Solo `rich`, `pyyaml`, `requests` (opcional).
- RNF4: Código auditable, dataclasses tipadas, sin magia.

## Criterios de aceptación (verificables)
| ID | Criterio | Verificación (Pass/Fail) |
|----|----------|--------------------------|
| AC1 | `centinela scan` lista puertos escuchando y conexiones activas, marcando SALIDA externa | Ejecutar `scan` en host; stdout muestra secciones "Puertos" y "Conexiones" con columna dirección/salida |
| AC2 | Una conexión saliente de prueba a IP externa es detectada como hallazgo en `watch` (o `scan` tras el evento) | Desde Exegol lanzar `nc <IP-externa> <puerto>`; `centinela scan` lo marca como sospechoso (severidad medium) |
| AC3 | Eventos persisten en SQLite | Tras scan, `sqlite3 ~/.centinela/store.db "SELECT count(*) FROM events;"` > 0 |
| AC4 | `centinela status` muestra último escaneo | stdout con timestamp + conteos |
| AC5 | Tests unitarios de parsing de red/proc y de scoring del motor pasan | `pytest tests/ -q` → 0 failed |
| AC6 | Sin errores de import/sintaxis en el paquete | `python3 -m py_compile` de todos los módulos → sin salida de error |

## Casos de uso
- U1: Usuario no técnico corre `centinela scan` y ve "Se detectó una conexión saliente a 185.x.x.x (país desconocido) desde el proceso 'curl'. ¿Es esperado?"
- U2: En `watch`, aparece alerta alta de conexión a IP aparecida en lista de amenazas.

## Contratos de datos (dataclasses)
- `PortInfo`: port, proto, addr, pid, process
- `ConnInfo`: pid, process, local_addr, remote_addr, remote_ip, remote_port, state, direction ("inbound"/"outbound"), is_external(bool)
- `ProcInfo`: pid, name, ppid, cmdline, has_net(bool)
- `Finding`: ts, severity ("info"/"low"/"medium"/"high"), kind, summary, detail, raw

## API / CLI
- `centinela scan [--json]`
- `centinela watch [--interval S]`
- `centinela status`

## Out-of-scope (esta fase)
- Contención (bloquear/matar) → Fase 2.
- Línea base/aprobación → Fase 3.
- Threat-intel feeds → Fase 4.
- Agente puente → Fase 5.
- Windows → Fase 6.

## Decisiones revisadas por auditor externo (2026-07-11)

El auditor externo (Claude, en representación de Pedro Sordo Martínez) revisó la spec/plan de Fase 1 antes de la integración y dictó 3 ajustes, aplicados a continuación y registrados en el historial SDD:

1. **R2 baja a `medium`**: "outbound ESTAB a IP externa" NO es `high` por defecto. En uso real (navegador, apps, updates) dispararía constantemente y contradice el KPI "0 falsos positivos crónicos" de mission.md, porque la línea base (Fase 3) aún no existe. `high` se reserva para match contra threat-intel (Fase 4) o combinación de señales (proceso desconocido + puerto no estándar + IP externa). Reflejado en RF5 y AC2.
2. **Limitación de `direction` documentada**: `ss` no indica quién inició la conexión; la heurística (outbound si ESTAB+externa) puede clasificar mal una inbound-ESTAB si Centinela corre en máquina con puertos expuestos. Documentado en plan.md y como comentario en `sensors/net.py`.
3. **Comportamiento sin sudo documentado**: si `ss -p` no resuelve PID/proceso sin privilegios, la mayoría de conexiones quedan `process=None` y R3 no puede evaluarse. No es "fallback silencioso": se documenta como limitación conocida en plan.md/README.
