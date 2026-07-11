---
fecha: 2026-07-11
estado: borrador-vivo
tipo: constitution
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
---

# Roadmap — Centinela

## Fase 0 — Constitución (ahora)
- mission.md, tech-stack.md, roadmap.md, LICENSE.

## Fase 1 — Núcleo + sensores Linux/WSL (MVP local)
- Daemon + store SQLite.
- Sensor de puertos/servicios.
- Sensor de conexiones de red (SALIDA destacada).
- Sensor de procesos.
- Motor de decisión básico (reglas + scoring).
- CLI `centinela status / scan / watch`.
- Criterio de éxito: detecta conexión C2 de prueba en entorno controlado.

## Fase 2 — Contención + lenguaje plano
- Backend de bloqueo IP (iptables/nftables).
- Matar proceso / cerrar puerto.
- Alertas en lenguaje plano (rich).
- Log de eventos.

## Fase 3 — Línea base + aprobación humana
- Modo aprendizaje de comportamiento habitual.
- Comando "deja continuar" → aprende como normal (whitelist por app/destino).
- Reducción de ruido.

## Fase 4 — Threat-intel
- Feeds online (CrowdSec/AbuseIPDB) opcional.
- Listas offline empaquetadas.
- Matcher de reputación.

## Fase 5 — Agente puente (AgentBridge)
- Detección del agente de IA activo en la PC.
- Notificación + confirmación vía agente ("¿esta app la instalaste tú?").
- Fallback a notificación de escritorio/CLI.

## Fase 6 — Backend Windows
- netsh/Windows Firewall, WMI, Event Log, Registro Run, Task Scheduler.
- Instalador `install.ps1`.
- Es el objetivo final (donde vive la superficie de ataque real del usuario).

## Fase 7 — Empaquetado + README + RESEARCH + CI
- README profesional, RESEARCH.md (fundamento, mapeo OWASP/NIST).
- CI (lint → tests → sonarcloud).
- Al ~90%: `gh repo create --source . --push` (NO antes).

## Dependencias / riesgos
- Windows backend requiere testing en entorno Windows real.
- Privilegios de contención: confirmación humana obligatoria.
