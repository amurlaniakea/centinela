---
feature: 007-empaquetado-publicacion
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base, 004-threat-intel, 005-agente-puente]
---

# Spec: Fase 7 — Empaquetado y publicación

## Objetivo
Dejar Centinela listo para instalación reproducible y auditoría externa, sin
publicarlo en remoto todavía. Cubre: instalador + servicio systemd, documentación
honesta (RESEARCH.md / README.md), CI (GitHub Actions) y verificación de P2 en
entorno controlado antes del `gh repo create --push`.

## Alcance
1. Instalador `install.sh` + unidad systemd `centinela-watch.service`.
2. `RESEARCH.md` — fundamento técnico, mapeo OWASP/NIST (nivel general),
   limitaciones conocidas consolidando TODO el backlog.
3. `README.md` definitivo — consolida Fases 1-5; Fase 6 (Windows) explícitamente
   "planificada, no implementada".
4. CI GitHub Actions — lint → pytest → py_compile. SonarCloud documentado como
   paso pendiente si requiere setup externo.
5. NO push a remoto. Intentar cerrar P2 (contención con sudo real) en entorno
   controlado; si no hay entorno, reportarlo sin inventar.

## Requisitos de diseño (CRITERIO PÚBLICO — confirmado por Sil)
Centinela se publica como proyecto público en GitHub para cualquier persona.
Seguridad por defecto para un desconocido que se lo instale sin preguntar nada.

- **Usuario de servicio dedicado `centinela`** (NO root, NO el usuario que
  instala). `install.sh` crea `useradd --system --no-create-home centinela`.
  El `.service` usa `User=centinela` + `AmbientCapabilities=CAP_NET_ADMIN
  CAP_KILL` + `CapabilityBoundingSet=` restringido a esas dos. Nada de root pleno.
- **Grupo `centinela-agent`** para el puente de agente (Fase 5). `agent/` pasa a
  `0o770` con grupo `centinela-agent`. El usuario `centinela` (daemon) también es
  miembro de `centinela-agent` para poder escribir `outbox.jsonl`/leer `inbox.jsonl`.
  El agente de IA de cada persona se añade a ese grupo manualmente
  (`usermod -aG centinela-agent <usuario_agente>`). Sin eso: solo alerta.
- **Contención automática es OPT-IN, no default.** El timer `agent-poll` NO se
  activa solo. `install.sh` imprime instrucciones claras de activación manual
  (`systemctl enable --now centinela-agent-poll.timer`) como paso consciente.
  README documenta "esto puede bloquear tráfico o matar procesos si lo activas".
- **`install.sh` idempotente**, verificable, con resumen final de
  usuario/grupo/permisos.
- **Fallback seguro por defecto**: recién instalado, Centinela vigila y avisa
  pero NO contiene nada automáticamente.

## Requisitos de estado/permisos (Hermes implementa)
- Env `CENTINELA_STATE_DIR` (fallback `~/.centinela`) mueve **AGENT_DIR, STORE_DIR
  y CONFIG_DIR** bajo el mismo dir en modo daemon. No solo AGENT_DIR: store.db y
  baseline.yaml también deben evitar `$HOME=/` de usuario de sistema.
- Env `CENTINELA_AGENT_GROUP` (opcional):
  - No definida → modo usuario personal: `0o700`/`0o600`, dueño único (Fase 5).
  - Definida → modo grupo: `0o770`/`0o660`, dueño `centinela:GRUPO`.
  - **Fallo duro**: si `CENTINELA_AGENT_GROUP` apunta a un grupo inexistente,
    abortar con error claro (NO silenciar con `except OSError: pass`). Cubrir con
    test. El patrón `except OSError: pass` solo es válido para "ya existe", no
    para "el grupo no existe".

## Requisitos de diseño (decisión previa, reemplazada)
~~Decisión root-vs-usuario~~: descartado root pleno. Se usa usuario de sistema
`centinela` + capabilities mínimas (ver arriba).

## Criterios de aceptación
- AC1: `install.sh` crea venv, instala deps, copia `.service`, e imprime
  instrucciones de `systemctl enable --now`.
- AC2: el `.service` corre `watch` sin bloquearse en `input()` (modo daemon).
- AC3: `RESEARCH.md` lista P1, P2, M1, I15 y heurística direction de Fase 1,
  marcando qué es test sintético vs verificado en condiciones reales.
- AC4: `README.md` consolida Fases 1-5 y marca Fase 6 como no implementada.
- AC5: CI GitHub Actions corre lint + pytest + py_compile en push/PR.
- AC6: NO se ejecuta `gh repo create --push`. P2 se intenta en entorno
  controlado; si no hay entorno, se reporta sin fabricar resultado.

## Fuera de alcance
- Push a GitHub (se hace tras aprobar Fase 7 y cerrar P2).
- Fase 6 Windows.
- Feed threat-intel online real (stub en Fase 4).
