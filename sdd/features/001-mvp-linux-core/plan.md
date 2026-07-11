---
feature: 001-mvp-linux-core
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
---

# Plan — Fase 1: Núcleo + Sensores Linux/WSL

## Enfoque
Paquete Python `centinela` con sensores que parsean salida de herramientas del SO (`ss`) y `/proc`. Sin librerías de captura de paquetes (no requiere root para lectura de `/proc` y `ss` sin `-p` privado; `-p` para proceso requiere permisos, con fallback).

## Estructura de archivos (a crear)
```
centinela/
  pyproject.toml            # package-mode=false, deps: rich, pyyaml
  src/centinela/
    __init__.py             # __version__ = "0.1.0"
    config.py               # carga ~/.centinela/config.yaml (defaults)
    store.py                # SQLite: init, log_event, get_last_scan
    sensors/
      __init__.py
      net.py                # collect_listening_ports(), collect_connections()
      proc.py               # collect_processes()
    engine.py               # evaluate(conns, procs) -> list[Finding]
    cli.py                  # scan / watch / status (rich)
  tests/
    test_net.py
    test_proc.py
    test_engine.py
```

## Contratos de interfaz (DEBEN cumplir los implementadores)
- `net.collect_listening_ports() -> list[PortInfo]`
  - Usa `ss -tulnp` (TCP/UDP listening). Parsea `Local Address:Port` y PID/program.
  - `PortInfo(port:int, proto:str, addr:str, pid:int|None, process:str|None)`
- `net.collect_connections() -> list[ConnInfo]`
  - Usa `ss -tunp` (sin -l). Para cada fila parsea local/peer y estado.
  - `is_external`: remote_ip no es privada (RFC1918/loopback/link-local) y no es IPv6 ULA/loopback.
  - `direction`: "outbound" si estado en (ESTAB, syn-sent) y es_external; "inbound" si estado en (ESTAB) y local es el que escucha (heurística: remote es_external y local puerto en listening set). Para MVP: direction="outbound" si is_external y estado en (ESTAB,SYN-SENT); sino "inbound"/"other".
- `proc.collect_processes() -> list[ProcInfo]`
  - Lee `/proc/[0-9]/stat`, `comm`, `cmdline`. `has_net` se rellena cruzando con conexiones (lo hace engine o cli).
  - `ProcInfo(pid:int, name:str, ppid:int, cmdline:str, has_net:bool=False)`
- `engine.evaluate(conns, procs, baseline=None) -> list[Finding]`
  - Reglas:
    - R1: conexión outbound a IP externa → Finding medium ("Conexión saliente externa").
    - R2: conexión outbound a IP externa con estado ESTAB → **medium** ("Posible canal C2 / exfiltración — requiere confirmación"). `high` se reserva para match threat-intel (Fase 4) o combinación de señales. Ver "Decisiones revisadas por auditor externo".
    - R3: proceso con red cuyo nombre no está en baseline de procesos conocidos → low ("Proceso con actividad de red no habitual").
  - `Finding(ts:float, severity:str, kind:str, summary:str, detail:str, raw:str)`

## Estrategia de testing
- Unit: parseo de salida `ss` sintética (fixtures de string) → assert PortInfo/ConnInfo.
- Unit: engine.evaluate con conns fixture → assert severidades.
- Sin root requerido para tests (usar fixtures, no ejecutar `ss` real en test).

## Riesgos y mitigaciones
- `ss -p` sin permisos no da PID → fallback: process=None, no falla.
- IPv6 parsing → manejar `[::1]:port` y `fe80::...`.
- Rendimiento → `ss` una sola vez por ciclo; cache.

## Orden de implementación
1. scaffolding (pyproject, __init__, config, store) — Builder A
2. sensors/net.py, sensors/proc.py — Builder B
3. engine.py, cli.py — Builder C
4. Integración + tests — Coordinator (yo)

## Decisiones revisadas por auditor externo (2026-07-11)

Aplicadas antes de la integración (ver spec.md, sección homónima):

### R2 — severidad medium (no high)
Regla corregida: `high` se reserva para match contra threat-intel (Fase 4) o combinación de señales (proceso desconocido + puerto no estándar + IP externa). Trade-off: una conexión saliente a cualquier IP externa es comportamiento normal de navegador/updates; elevarla a high generaría falsos positivos crónicos y rompería el KPI de mission.md antes de tener línea base (Fase 3).

### Limitación de `direction` (sensors/net.py)
`ss` reporta estado y extremos pero NO el iniciador. La heurística actual (direction="outbound" si is_external y estado en {ESTAB,SYN-SENT}) es una aproximación directional, no una verdad. En una máquina con puertos escuchando expuestos a la red, una inbound-ESTAB podría clasificarse como outbound. Acción: añadir comentario explícito en `sensors/net.py` y no presentar `direction` como exacto en la UI. Mejora futura: cruzar con el set de listening ports + `conntrack -L` para deducir iniciador real cuando esté disponible.

### Comportamiento sin sudo (R3)
`ss -p` requiere privilegios para resolver PID/proceso. Sin sudo, la mayoría de conexiones devuelven `pid=None, process=None`. Consecuencia conocida y documentada: **R3 (proceso con red no habitual) no puede evaluarse sin privilegios** porque no hay nombre de proceso que cruzar. No se oculta: el README y la salida `centinela scan` indicarán "sin privilegios: detección por proceso limitada; ejecuta con sudo para PID". R1/R2 (por IP/dirección) sí funcionan sin sudo.

### Acción en integración
Builder C entregará R2 como `high`; el Coordinador (Hermes) corrige a `medium` en `engine.py` durante la integración y añade los comentarios de limitación en `sensors/net.py`. Queda como tarea de integración T20 (ver tasks.md).
