---
fecha: 2026-07-11
estado: borrador-vivo
tipo: constitution
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
---

# Tech Stack — Centinela

## Lenguaje
- **Python 3.11+** para el núcleo (multiplataforma, ecosistema de red/procesos maduro, fácil de leer y auditar).

## Arquitectura
- **Daemon** (servicio en segundo plano) que orquesta sensores.
- **Backends por SO** aislados tras una interfaz común `SensorBackend`:
  - Linux/WSL: `ss`/`/proc`, `iptables`/`nftables` para bloquear, `systemd`/`cron`.
  - Windows (objetivo final): `netsh`/Windows Firewall, WMI, Event Log, claves de registro `Run`, Task Scheduler.
- **Motor de decisión** desacoplado (reglas + scoring), sin dependencias pesadas de ML en v1 (Jaccard/TF-IDF/sets, no torch).
- **Store** local SQLite para línea base, aprobaciones y log.
- **Canal de agente**: interfaz `AgentBridge` que delega notificación/confirmación al agente de IA activo (Hermes u otro) vía subproceso/API local; fallback a CLI/desktop notification si no hay agente.

## Dependencias (mínimas, auditables)
- `rich` — salida CLI legible.
- `requests` — feeds de threat-intel online (opcional).
- `pyyaml` — config.
- Sin torch / sentence-transformers (hardware modesto). Se documenta el tradeoff en RESEARCH.md.

## Empaquetado
- `pyproject.toml` con `package-mode = false` (es app/tool, no libre).
- Instalador: script `install.sh` (Linux/WSL) y `install.ps1` (Windows) que registra el daemon y el backend de firewall.
- README + RESEARCH.md como estándar SDD.

## Convenciones
- Una feature/fix por commit.
- Paths de spec vivos en `sdd/`.
- Autoría: "Pedro Sordo Martínez — amurlaniakea@gmail.com", licencia AGPL-3.0-or-later, año 2026.

## Riesgos técnicos y mitigaciones
- **Privilegios**: bloquear IP / matar proceso requiere root/admin. Mitigación: el daemon corre con privilegios mínimos y eleva solo la acción de contención vía sudo/runas con confirmación.
- **Rate de eventos**: ventanas de muestreo + agregación para no saturar. Mitigación: polling con cooldown configurable.
- **Falsos positivos**: línea base + aprobación humana como mecanismo principal. Mitigación: modo "aprendizaje" inicial de N horas.
