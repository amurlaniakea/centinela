---
titulo: RESEARCH — Fundamento técnico y limitaciones de Centinela
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
actualizado: 2026-07-11
---

# RESEARCH — Centinela

Documento honesto de lo que Centinela hace, cómo, y — sobre todo — **qué NO
garantiza**. Es la lectura obligatoria antes de instalarlo en producción.

## 1. Fundamento técnico

Centinela es un daemon de ciberseguridad personal para Linux/WSL. Vigila la
máquina local (puertos, conexiones salientes, procesos, persistencia) y alerta
cuando detecta comportamiento sospechoso, con lenguaje plano. Opcionalmente
contiene (bloquea IP, cierra listener, mata proceso) previa confirmación.

### 1.1 Sensores
- **Puertos**: `ss -tlnp` / `ss -ulnp` (listeners). Parseo de salida de `ss`.
- **Conexiones**: `ss -tnp` (ESTABLISHED salientes). Se cruza con la tabla de
  rutas para decidir "externo" vs "local".
- **Procesos**: `/proc` (lectura de `comm`, `cmdline`, `exe`, `status`).
- **Persistencia**: rastreo de servicios del usuario / crontab / systemd user.

### 1.2 Motor de reglas (engine.py)
Cada escaneo evalúa `listen_ports`, `conns`, `procs` y emite `Finding`s:

- **R1 (proceso desconocido escuchando)**: un proceso que no está en la línea
  base escucha en un puerto. Severidad `low`/`medium`.
- **R2 (posible C2)**: conexión `ESTABLISHED` saliente a IP externa. Severidad
  `medium` por defecto. Se eleva a `high` SOLO si la IP remota coincide con un
  IOC de threat-intel (Fase 4). En `watch` las IOCs offline se aplican siempre;
  en `scan` solo con `--threat-intel`.
- **R3 (proceso desconocido escuchando sin línea base activa)**: variante de R1
  cuando no hay línea base confirmada. Se suprime si la línea base está activa
  (para no duplicar con R1).

### 1.3 Contención (containment.py)
Acciones, todas con confirmación humana (o del agente, Fase 5) y nunca
irreversibles sin sí explícito:
- `block_ip`: `iptables -I OUTPUT -d <ip> -j DROP` (egress C2). Reverse
  documentado: `iptables -D OUTPUT -d <ip> -j DROP`. También `nft` si aplica.
- `close_listener`: `fuser -k <puerto>/tcp` (solo `fuser`; `ss` no mata).
- `kill_proc`: `kill` tras verificar identidad via `/proc/<pid>/comm` contra el
  nombre esperado, y protegiendo PIDs del sistema (`_PROTECTED_PIDS={1}`).

### 1.4 Línea base (baseline.py)
Aprende "lo normal" de la máquina (procesos/puertos conocidos) y reduce falsos
positivos. `learn` propone, `baseline commit` requiere confirmación explícita
(muestra lo propuesto antes de aplicar).

### 1.5 Threat-intel (threat_intel.py)
Híbrido:
- **Offline** (por defecto): IOCs empaquetados en `data/ioc.yaml`. Sin red.
- **Online** (opcional): stub `ThreatIntelFeed`, desactivado por defecto; si se
  activa sin implementación real lanza `NotImplementedError`. Nunca hace red solo.

### 1.6 Puente de agente (agent_bridge.py, Fase 5)
Canal JSONL local (sin red, sin credenciales) entre Centinela y un agente de IA
de la PC:
- `notify` escribe el hallazgo en `outbox.jsonl` (con un `id` uuid).
- El agente escribe su confirmación en `inbox.jsonl` con `ref_id` = ese `id`.
- `agent-poll` aplica contención SOLO si `ref_id` es válido (registrado en
  `notified.jsonl`, no consumido, y corresponde al hallazgo exacto en el store
  vía `notify_id`).

### 1.7 Empaquetado (Fase 7)
- Usuario de sistema dedicado `centinela` (sin home, sin login).
- `watch` corre como `centinela` SIN capabilities (solo alerta).
- `agent-poll` (oneshot, desactivado) tiene `CAP_NET_ADMIN`+`CAP_KILL` y se
  habilita solo con `systemctl enable --now centinela-agent-poll.timer` (opt-in).
- Estado bajo `/var/lib/centinela` vía `CENTINELA_STATE_DIR`.
- `agent/` con grupo `centinela-agent` (0o770) para que el agente de IA pueda
  confirmar; el daemon y el agente son miembros.

## 2. Mapeo aproximado contra estándares

Nivel general, no exhaustivo ni certificable. No forzamos categorías que no
encajan.

### 2.1 OWASP ASVS (v4)
- **V1.5 / V4 (seguridad de configuración y del entorno)**: vigilancia de
  puertos/procesos = detección de configuración expuesta. Aproximación.
- **V11 (seguridad de negocio / lógica)**: las reglas R1-R3 son controles de
  integridad de comportamiento. No es ASVS de app web, pero el *espíritu* (detectar
  desviaciones del comportamiento esperado) es análogo.
- **No aplica**: ASVS está diseñado para apps web (auth, inyección, etc.).
  Centinela no es una app web; no reclamamos cobertura ASVS.

### 2.2 NIST SP 800-53 (Rev. 5)
- **SI-4 (System Monitoring)**: monitoreo de puertos, conexiones, procesos.
- **SI-7 (Software, Firmware, and Information Integrity)**: detección de procesos
  desconocidos / persistencia.
- **CM-7 (Least Functionality)**: matar cerrar listeners/procesos no deseados =
  reducir superficie.
- **RA-5 (Vulnerability Monitoring and Scanning)**: threat-intel offline cruza
  contra IOCs conocidos.
- **AC-6 (Least Privilege)**: el daemon `watch` corre sin capabilities; solo
  `agent-poll` (opt-in) las tiene.
- **IR-4 / IR-5 (Incident Handling / Alerting)**: alerta + notificación al agente.
- **No aplica / parcial**: SI-4/SI-7 dependen de la calidad de las heurísticas
  (ver limitaciones); no son controles "garantizados".

## 3. Limitaciones conocidas (CRÍTICO — léelo)

Esto es lo que Centinela **NO** garantiza. Consolidado de todo el backlog.

### 3.1 P1 — AC2 real con Exegol no verificado
El escenario de contención end-to-end descrito en el plan original (contención
en un contenedor Exegol) **no se ejecutó**: la CLI de Exegol rotaba (`TypeError`).
Está cubierto solo por tests unitarios controlados, no por una corrida real en
el entorno previsto.

### 3.2 P2 — Contención con `sudo` real no probada end-to-end
`block_ip`/`kill_proc` se probaron en modo `dry-run` (verifica el comando que
*se generaría*), pero **no** con `sudo` real aplicando la regla contra una
conexión de prueba y comprobando `iptables -L OUTPUT`. En WSL el entorno puede
no permitir `CAP_NET_ADMIN` real. Ver apartado "P2" en el plan de Fase 7: se
intenta en entorno controlado antes del push; si no hay entorno, se reporta sin
inventar.

### 3.3 M1 — `kill_proc` compara `comm` truncado a 15 chars
`/proc/<pid>/comm` está truncado por el kernel a 15 caracteres. La verificación
de identidad del proceso a matar usa ese campo truncado, así que un proceso con
nombre largo solo se compara en sus primeros 15 chars. Es una mejora de
robustez pendiente (usar `exe` o `cmdline` completo para la verificación).

### 3.4 I15 — Fila duplicada en store por `notify` + `scan`
`cmd_notify` re-registra el hallazgo con `notify_id` además del registro que
hizo `_do_scan` durante el `scan` original. Eso deja dos filas en `events` para
el mismo evento lógico. **No rompe la seguridad** (el lookup por `notify_id` es
exacto y la validación de `ref_id` sigue siendo sólida), pero infla el conteo de
`status` y puede confundir auditorías futuras. Backlog menor, no bloqueante.

### 3.5 Heurística `direction` (Fase 1)
La decisión "externo vs local" y "inbound vs outbound" se basa en cruzar la IP
remota contra la tabla de rutas local. Es una aproximación:
- No detecta conexiones a través de proxies/VPN/tor de forma fiable.
- IPs en ranges reservados (RFC5737, RFC1918) se tratan como locales; si una de
  ellas es usada por un atacante en tu LAN, podría no marcarse como externa.
- No hay inspección de contenido: una conexión cifrada a C2 no se distingue por
  payload, solo por metadata (IP, puerto, estado).

### 3.6 Asunción de confianza del grupo `centinela-agent` (Fase 7)
El modelo de amenaza de la contención por agente asume que **tú controlas quién
entra en el grupo `centinela-agent`**. Cualquier proceso/local-user que sea
miembro de ese grupo puede escribir `inbox.jsonl` y, si además está habilitado
`agent-poll.timer`, disparar contención contra el hallazgo referenciado por
`ref_id`. Mitigaciones ya presentes:
- El `ref_id` debe corresponder a un hallazgo REAL notificado (registrado en
  `notified.jsonl`) y no consumido — no basta con inventar un `ref_id`.
- La cadena es `ref_id` -> hallazgo EXACTO en el store (no "el último del kind").
- Sin `agent-poll.timer` habilitado, Centinela nunca contiene automáticamente.
Pero la confianza de fondo es: el grupo `centinela-agent` = entidad autorizada.
Si un atacante ya es miembro de ese grupo, tiene capacidad de contención. Esto
debe quedar explícito para cualquiera que audite el proyecto: **el grupo es un
límite de confianza, no un límite criptográfico**.

### 3.7 Sin red de threat-intel online
Las IOCs empaquetadas son *documentales* (rangos RFC5737 marcados como ejemplo,
no amenazas reales). No hay feed online activo. Centinela no se entera de IOCs
nuevos salvo que tú los añadas a `ioc.yaml` o implementes un feed.

### 3.8 Cobertura de tests
- La mayoría de los tests son **sintéticos** (Fixtures con `ConnInfo`/`ProcInfo`
  construidos en memoria, no captura real de `ss`/`/proc` en una máquina viva).
- Verificado en condiciones reales (host): permisos de `agent/`, rechazo de
  confirmación falsa, ausencia de red en `agent_bridge.py`, sintaxis de
  `install.sh`.
- **NO verificado en condiciones reales**: P2 (contención `sudo` real), P1
  (Exegol), comportamiento de `watch` como servicio systemd bajo carga.

## 4. Qué está cubierto por tests sintéticos vs verificado en real

| Funcionalidad            | Tests sintéticos | Verificado en host real |
|--------------------------|-----------------|-------------------------|
| Motor R1/R2/R3           | Sí              | Parcial (scan manual)   |
| Contención dry-run       | Sí              | Sí (comando generado)   |
| Contención sudo real     | No (pendiente)  | NO (P2)                 |
| Línea base               | Sí              | Parcial (commit manual) |
| Threat-intel offline     | Sí              | Sí (carga ioc.yaml)     |
| Puente agente (ref_id)   | Sí              | Sí (rechazo falsific.)  |
| Permisos agent/          | Sí              | Sí (stat 700/600/770)   |
| install.sh               | No              | Sí (bash -n + resumen)  |
| systemd .service         | No              | NO (no arrancado en CI) |

## 5. Decisión de diseño: menor privilegio por defecto
Centinela se publica para cualquier persona. Recién instalado:
- `watch` vigila y avisa. **No contiene nada.**
- La contención automática por agente es **opt-in** (`agent-poll.timer`).
- El daemon permanente no tiene capabilities que no usa.

Esto es deliberado: un desconocido que se lo instale no debe despertar con IPs
bloqueadas o procesos muertos sin haber decidido activamente eso.
