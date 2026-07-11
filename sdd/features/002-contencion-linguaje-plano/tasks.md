---
feature: 002-contencion-linguaje-plano
fecha: 2026-07-11
estado: completado
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano]
---

# Tasks — Fase 2: Contención con confirmación + lenguaje plano

## Veredicto de auditoría externa (Claude, 2026-07-11): APROBADA (con 7 correcciones)
Corrigió 4 puntos de diseño + 3 hallados en revisión: cadena OUTPUT/-d en block_ip,
quitar fallback ss roto de close_listener, verificación de identidad de PID en kill_proc,
campos estructurados pid/remote_ip en Finding (sin regex sobre texto), EOFError en input().
AC2 con sudo real queda para prueba end-to-end del usuario. M1 (TASK_COMM_LEN) anotado.

## Checklist atómico (Fase 2) — cerrado
- T1-T12 completados. Ver detalle en commits/tasks.md de la sesión.


