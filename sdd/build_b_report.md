# Builder B — Reporte de entrega: sensores de red y procesos

**Proyecto:** Centinela (centinela de ciberseguridad personal, Python)
**Builder:** B (sensores `net.py` y `proc.py`, Linux/WSL)
**Fecha:** 2026-07-11

## Archivos creados

| Archivo | Contenido |
|---------|-----------|
| `/home/sil/centinela/src/centinela/sensors/__init__.py` | Paquete vacío con `__all__` exportando los símbolos públicos. |
| `/home/sil/centinela/src/centinela/sensors/net.py` | `PortInfo`, `ConnInfo`, `collect_listening_ports()`, `collect_connections()`, `_parse_ss_addr()`. |
| `/home/sil/centinela/src/centinela/sensors/proc.py` | `ProcInfo`, `collect_processes()`. |

No se crearon `pyproject`, `config`, `store`, `engine` ni `cli` (otros builders los aportan).

## Contratos cumplidos (exactos)

### `net.py`
- `PortInfo`: `port:int, proto:str, addr:str, pid:int|None, process:str|None`
- `ConnInfo`: `pid:int|None, process:str|None, local_addr:str, remote_addr:str, remote_ip:str, remote_port:int|None, state:str, direction:str, is_external:bool`
- `collect_listening_ports() -> list[PortInfo]`: ejecuta `ss -tulnp`, parsea cada fila.
  Maneja `0.0.0.0:22`, `[::]:22`, `127.0.0.53%lo:53` (zone-id) y Process vacío
  (sin permisos) → `pid=None, process=None` sin fallar.
- `collect_connections() -> list[ConnInfo]`: ejecuta `ss -tunp`. Determina `remote_ip`,
  `remote_port`, `is_external` (vía `ipaddress`: no RFC1918, no loopback, no link-local,
  no ULA) y `direction`:
  - `outbound` si `is_external` y state en `(ESTAB, SYN-SENT)`
  - `inbound` si `is_external` y `ESTAB` y el puerto local está en listening
  - `other` en otro caso.
  Maneja IPv6 `[::1]:port` y `[fe80::1%eth0]:port`.
- `_parse_ss_addr(s) -> (ip, port)`: helper interno que maneja corchetes IPv6 y zone-id.

### `proc.py`
- `ProcInfo`: `pid:int, name:str, ppid:int, cmdline:str, has_net:bool=False`
- `collect_processes() -> list[ProcInfo]`: lee `/proc/[0-9]*/{stat,comm,cmdline}`.
  `pid` de la carpeta, `name` de `comm`, `ppid` del campo 4 de `stat` (parseado desde el
  último `)` para ignorar paréntesis en el nombre), `cmdline` unido por espacios.
  `has_net=False` por defecto. Omite procesos no legibles (sin root) sin fallar.

## Verificación ejecutada

Entorno: venv en `/home/sil/centinela/.venv` (Python 3.12.3, se creó e instaló
`rich pyyaml pytest`). `ss` disponible en `/usr/bin/ss`.

### `py_compile` (sin salida = OK)
```
$ .venv/bin/python3 -m py_compile src/centinela/sensors/*.py
exit: 0   (sin salida = ok)
```

### Raw stdout de `python3 /tmp/check_b.py` (dentro del venv)
```
=== Centinela Builder B: verificación de sensores ===
Puertos en escucha: 10
Conexiones: 5  (is_external=5)
Procesos: 77

--- Muestra de puertos (hasta 5) ---
  port=53 proto=udp addr='127.0.0.54' pid=None process=None
  port=53 proto=udp addr='127.0.0.53%lo' pid=None process=None
  port=323 proto=udp addr='127.0.0.1' pid=None process=None
  port=323 proto=udp addr='::1' pid=None process=None
  port=34491 proto=tcp addr='127.0.0.1' pid=5768 process='chrome'

--- Primera conexión OUTBOUND externa ---
  pid=19330 process='hermes'
  local_addr='172.24.188.82'
  remote_addr='104.18.3.115'
  remote_ip='104.18.3.115' remote_port=443
  state='ESTAB' direction='outbound' is_external=True

OK: contratos de tipos cumplidos.
check_b exit: 0
```

## Hallazgos / notas

- El parseo de `ss` se hizo con `split()` + `maxsplit` sobre las primeras columnas y
  juntando la columna `Process` (que puede contener espacios dentro de `users:(...)`).
- `is_external` usa `ipaddress` sobre la IP sin el zone-id (`%eth0`). Se clasifica como no
  externa también `multicast`, `reserved` y `unspecified` además de los rangos pedidos,
  por seguridad (evita falsos positivos de "externo").
- Las 5 conexiones detectadas son externas (la máquina tiene tráfico de salida activo:
  `hermes`, `chrome`, etc.). La conexión `CLOSE-WAIT` externa queda como `direction='other'`
  según el contrato (solo `ESTAB`/`SYN-SENT` cuentan como `outbound`).
- `collect_processes()` devolvió 77 procesos sin necesidad de root (omite los no legibles).
- `py_compile` sin salida confirma sintaxis correcta en los 3 módulos.
