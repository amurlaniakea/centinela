---
feature: 007-empaquetado-publicacion
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base, 004-threat-intel, 005-agente-puente]
---

# Plan: Fase 7 — Empaquetado y publicación

## Pasos
1. **Usuario de sistema dedicado `centinela`** (Sil confirmó criterio público).
   NO root. `install.sh` ejecuta `useradd --system --no-create-home centinela`
   de forma idempotente (no falla si ya existe). Grupo `centinela-agent` para el
   puente; `centinela` es miembro.

2. **install.sh** (idempotente):
   a. Detectar si se corre como root; si no, abortar con mensaje claro (root
      necesario para crear usuario/grupo y copiar a /etc/systemd/system).
   b. Crear grupo `centinela-agent` (idempotente).
   c. Crear usuario `centinela` (idempotente) y añadirlo a `centinela-agent`.
   d. Crear venv, instalar deps (`pip install -e .` o requirements).
   e. Crear `~/.centinela/agent/` con `0o770` y grupo `centinela-agent`.
   f. Copiar `centinela-watch.service` a `/etc/systemd/system/`.
   g. Copiar `centinela-agent-poll.service` + `.timer` (DESACTIVADOS).
   h. `systemctl daemon-reload`.
   i. Imprimir resumen: usuario/grupo/permisos, y PASO OPCIONAL de activación
      consciente del timer de contención automática.

3. **centinela-watch.service**: `User=centinela`,
   `AmbientCapabilities=CAP_NET_ADMIN CAP_KILL`,
   `CapabilityBoundingSet=CAP_NET_ADMIN CAP_KILL`, `NoNewPrivileges=true`,
   `StandardInput=null` (sin `input()` en daemon), `Type=simple`,
   `ExecStart=<venv>/centinela watch`.

4. **centinela-agent-poll.service** + **.timer**: el timer NO se habilita solo.
   `ExecStart=<venv>/centinela agent-poll`. El usuario decide activarlo.

5. **RESEARCH.md / README.md / CI**: mismo alcance que antes.

6. **P2 en entorno controlado**: intentar `sudo centinela contain --yes` real.
   Si WSL no permite NET_ADMIN, reportar sin fabricar.

## Riesgos
- `CAP_NET_ADMIN` permite manipular firewall; acotado por `CapabilityBoundingSet`.
- `CAP_KILL` permite matar procesos alcanzables; `kill_proc` ya verifica identidad.
- systemd en WSL: documentar `systemctl --user` o habilitar systemd en WSL2.
