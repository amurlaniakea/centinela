---
feature: 004-threat-intel
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base]
---

# Spec — Fase 4: Threat Intelligence (híbrido)

## Objetivo
Enriquecer los hallazgos con inteligencia de amenazas: marcar IPs/procesos
conocidos como maliciosos para elevar la severidad (p.ej. R2 `posible_c2`
pasa a `high` si la IP está en una lista de C2 conocidos). Esto es lo que
Fase 2 dejó pendiente: el nivel `high` reservado para threat-intel.

## Decisiones de diseño (confirmadas por usuario — regla #3)
- D4.1: **Híbrido**. Por defecto: threat-intel OFFLINE empaquetado (un archivo
  `data/ioc.yaml` con indicadores de compromiso conocidos, versionado en el
  repo y actualizable por el usuario). Sin red saliente.
- D4.2: Feeds ONLINE son OPCIONALES y el usuario los activa explícitamente
  (config `threat_intel_online: true` + endpoint). Nunca se activan solos.
  En Fase 4 solo se define el contrato y un stub de feed; la integración real
  con proveedores externos es Fase 4+.
- D4.3: Los IOCs offline son conservadores: solo marcan lo que es conocido
  (C2, malware). No generan falsos positivos por listas agresivas.

## Requisitos funcionales
- RF1: `centinela.cli scan` con `--threat-intel` (o config) cruza conexiones
  contra `data/ioc.yaml`; si una IP remota coincide, eleva el hallazgo a `high`.
- RF2: `data/ioc.yaml` empaquetado en el repo (offline por defecto).
- RF3: Feed online opcional tras contrato `ThreatIntelFeed` (stub en Fase 4).
- RF4: Sin IOCs, comportamiento = Fase 1/2/3 (ninguna elevación).

## Criterios de aceptación
- AC1: Conexión a IP en `ioc.yaml` eleva hallazgo a `high` (test unitario).
- AC2: Sin IOCs (o IP no lista), severidad se mantiene (medium/low).
- AC3: `data/ioc.yaml` se carga offline (sin red).
- AC4: `py_compile` limpio; tests pasan.
- AC5: Feed online es stub (no hace red real) y está desactivado por defecto.

## Pendientes arrastrados
- P1 (Fase 1): AC2 real con Exegol.
- P2 (Fase 2): AC2 `sudo` real.
- M1 (Fase 2): `kill_proc` comm truncado 15 chars.
- T10 (Fase 3): README Fase 3.

## Riesgos
- Lista offline obsoleta → falsos negativos. Mitigado: usuario actualiza yaml.
- Feed online roto → no debe romper el scan. Mitigado: fallback a offline.
