---
fecha: 2026-07-11
estado: borrador-vivo
tipo: constitution
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
---

# Mission — Centinela

## Visión
Centinela es un centinela de ciberseguridad personal, ligero, que corre en segundo plano en el endpoint (PC) del usuario no técnico, vigila de forma continua la red y los procesos, **explica en lenguaje claro** lo que ocurre, **alerta y contiene** amenazas reales, y **aprende qué es normal en ESA PC** para no molestar con falsos positivos.

## Para quién
Personas sin conocimientos de ciberseguridad que quieren protección real en su PC y no saben cómo proveérsela. La superficie de amenaza real no es "alguien entrando por el puerto", es sobre todo tráfico de SALIDA a C2, persistencia silenciosa y aplicaciones recién instaladas que filtran datos.

## Qué HACE (in-scope)
1. Monitor de puertos/servicios escuchando en la PC.
2. Monitor de conexiones de red, hincando en la **SALIDA** (destinos externos, C2-like).
3. Monitor de procesos (nuevos, sin firmar, padres sospechosos).
4. Monitor de persistencia (tareas programadas, arranque, claves de registro Run, cron).
5. Matcher de threat-intel (reputación IP/dominio) — online y/o offline.
6. Motor de decisión: puntúa severidad y responde con ALERTAR / BLOQUEAR / MATAR / CERRAR / CUARENTENA.
7. **Lenguaje plano**: cada alerta explica qué pasa y propone acción.
8. **Aprobación humana**: el usuario puede decir "deja continuar" a una salida sospechosa (p.ej. app nueva que descargó ayer) y Centinela lo aprende como normal.
9. **Línea base adaptativa**: aprende el comportamiento habitual de la PC y baja el ruido.
10. **Integración con agente personal**: Centinela habla con el agente de IA activo en la PC para notificar, pedir confirmación y recibir contexto ("¿esta app la instalaste tú?").

## Qué NO HACE (out-of-scope / honestidad)
- No "neutraliza a un hacker a distancia" (no existe). Contiene el daño: bloquea IP, mata proceso, cierra puerto, quita persistencia.
- No es un antivirus completo con motor de firmas propio (reusa threat-intel comunitario).
- No garantiza protección perfecta; reduce riesgo y da visibilidad.
- No reemplaza backups ni buenas prácticas del usuario.

## KPIs de éxito
- Detección de una conexión C2 de prueba en entorno controlado (AC verificable).
- 0 falsos positivos crónicos tras aprender línea base (el usuario aprueba y no vuelve a molestar).
- Tiempo de respuesta de alerta < 5s tras el evento.
- Huella de memoria del daemon < 80 MB en reposo (ligero).

## Filosofía
La seguridad no debe ser oscura. El usuario merece saber QUÉ pasa, POR QUÉ y QUÉ hacer. Centinela es transparente por diseño.
