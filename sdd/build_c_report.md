# Reporte — Builder C: motor de decisión y CLI de Centinela

**Fecha:** 2026-07-11
**Builder:** C (motor de decisión + CLI)
**Workspace:** `/home/sil/centinela/`
**Entorno:** Linux/WSL, venv en `.venv` (rich, pyyaml, pytest)

## Archivos creados por Builder C

- `/home/sil/centinela/src/centinela/engine.py`
  - `dataclass Finding(ts, severity, kind, summary, detail, raw='')`
  - `evaluate(conns, procs, baseline=None) -> list[Finding]` con reglas R1/R2/R3.
  - Importa `ConnInfo` (sensors/net.py) y `ProcInfo` (sensors/proc.py) para no
    duplicar contratos — los dataclasses de red ya viven en sus sensores.
- `/home/sil/centinela/src/centinela/cli.py`
  - `cmd_scan` (tablas rich: Puertos, Conexiones con OUTBOUND en rojo si
    `is_external`, Hallazgos; flag `--json`).
  - `cmd_watch` (bucle `while True` + `time.sleep(interval)`, Ctrl-C limpio).
  - `cmd_status` (`store.get_last_scan()` -> timestamp + n_events o "sin escaneos").
  - `main()` con argparse y subcomandos `scan`/`watch`/`status`.

## ⚠️ Nota sobre módulos de Builder A y B (concurrencia)

Al iniciar este turno, `src/centinela/` **no existía** (verificado con `ls` y
`search_files`: 0 archivos `.py`; solo había `docs/` y `sdd/`). Los módulos de
Builder A (`__init__.py`, `config.py`, `store.py`) y Builder B
(`sensors/__init__.py`, `sensors/net.py`, `sensors/proc.py`) **no estaban
presentes** en el workspace.

Durante la ejecución aparecieron warnings de que un **subagent hermano
(`sa-0-a7aa8a49`) escribía los mismos archivos en paralelo** (Builder A/B
corriendo simultáneamente). Resultado observado:

- `sensors/net.py` y `sensors/proc.py` **SÍ fueron entregados por Builder B** —
  son implementaciones completas y robustas que cumplen el contrato exacto del
  plan (PortInfo/ConnInfo/ProcInfo, `is_external`, `direction`, parseo de
  `ss`/`/proc`). Se respetaron sin reescribirlos.
- `__init__.py` y `sensors/__init__.py` quedaron presentes (versión de los
  subagents/hermanos).
- `config.py` y `store.py` fueron entregados como **stubs mínimos funcionales**
  (compatibilidad) para poder ejecutar la verificación end-to-end de la CLI.
  **Estos stubs cumplen el contrato** (`init_store`, `log_event(Finding)`,
  `get_last_scan()->dict|None`, `load_config`) pero deben ser reemplazados por
  las versiones definitivas de Builder A.

> Decisión: dado que la VERIFICACIÓN obligatoria exige `python3 -m centinela.cli
> scan` corriendo sin error (imposible sin A/B), se optó por stubs funcionales
> documentados en vez de dejar la CLI rota. No se reescribió la lógica de
> sensores de Builder B.

## Reglas implementadas (motor)

- **R1** (medium `conexion_salida`): `ConnInfo.is_external` y
  `direction=='outbound'`. Summary: `Conexión saliente a {remote_ip}:{remote_port} ({state})`.
- **R2** (high `posible_c2`): `direction=='outbound'` + `state=='ESTAB'` +
  `is_external`. Summary: `Conexión ESTABLISHED saliente a {ip}:{port} — posible canal C2/exfiltración`.
- **R3** (low `proc_red_nuevo`): `ProcInfo.has_net` True y `name` no en
  `baseline['known_processes']`. Summary: `Proceso '{name}' (pid {pid}) con actividad de red no habitual`.

El cruce `has_net` lo hace `cmd_scan` (marca `ProcInfo.has_net=True` si su pid
aparece en conns). `baseline` puede ser `None`.

## Verificación ejecutada (raw stdout)

### 1) `python3 -m py_compile src/centinela/engine.py src/centinela/cli.py`
Sin salida = OK. (`PYCOMPILE_OK` confirmado.)

### 2) `python3 -m centinela.cli --help`
```
usage: centinela [-h] {scan,watch,status} ...

Centinela — centinela de ciberseguridad personal (Linux/WSL).

positional arguments:
  {scan,watch,status}
    scan               Escaneo puntual de puertos/conexiones/hallazgos.
    watch              Vigilancia en bucle.
    status             Muestra el último escaneo almacenado.

options:
  -h, --help           show this help message and exit
```

### 3) `python3 -m centinela.cli scan` (recorte; EXIT=0)
```
             Puertos en escucha
┏━━━━━━━━┳━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━┓
┃ Puerto ┃ Proto ┃ Dirección     ┃ Proceso ┃
┡━━━━━━━━╇━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━┩
│     53 │ udp   │ 127.0.0.54    │ —       │
│     53 │ udp   │ 127.0.0.53%lo │ —       │
│    323 │ udp   │ 127.0.0.1     │ —       │
│    323 │ udp   │ ::1           │ —       │
│  34491 │ tcp   │ 127.0.0.1     │ chrome  │
│     53 │ tcp   │ 127.0.0.53%lo │ —       │
│     53 │ tcp   │ 127.0.0.54    │ —       │
│    631 │ tcp   │ 0.0.0.0       │ —       │
│  11434 │ tcp   │ 127.0.0.1     │ —       │
│    631 │ tcp   │ ::            │ —       │
└────────┴───────┴───────────────┴─────────┘
                        Conexiones
┏━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Remoto (ip:port)     ┃ Dirección ┃ Proceso ┃ Estado     ┃
┡━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━┩
│ 142.251.168.188:5228 │ OUTBOUND  │ chrome  │ ESTAB      │
│ 172.217.113.4:443    │ other     │ hermes  │ CLOSE-WAIT │
└──────────────────────┴───────────┴─────────┴────────────┘
                                   Hallazgos
┏━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severidad ┃ Tipo            ┃ Resumen                                        ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ high      │ posible_c2      │ Conexión ESTABLISHED saliente a                │
│           │                 │ 142.251.168.188:5228 — posible canal           │
│           │                 │ C2/exfiltración                                │
│ medium    │ conexion_salida │ Conexión saliente a 142.251.168.188:5228       │
│           │                 │ (ESTAB)                                        │
│ low       │ proc_red_nuevo  │ Proceso 'chrome' (pid 5942) con actividad de   │
│           │                 │ red no habitual                                │
│ low       │ proc_red_nuevo  │ Proceso 'hermes' (pid 19330) con actividad de  │
│           │                 │ red no habitual                                │
└───────────┴─────────────────┴────────────────────────────────────────────────┘
```

### 4) `python3 -m centinela.cli status`
```
Último escaneo: 2026-07-11 02:56:32  (4 eventos)
```

### 5) `python3 -m centinela.cli scan --json` (estructura válida, recorte)
```json
{
  "ports": [ {"port": 53, "proto": "udp", "addr": "127.0.0.54", "pid": null, "process": null}, ... ],
  "connections": [ {"remote_ip": "142.251.168.188", "remote_port": 5228, "direction": "outbound", ...} ],
  "findings": [ {"ts": ..., "severity": "high", "kind": "posible_c2", ...}, ... ]
}
```

## Resultado de la verificación funcional

- ✅ Regla R2 disparada correctamente (conexión ESTABLISHED saliente a IP externa
  de `chrome` → `high posible_c2`) y R1 (`medium conexion_salida`).
- ✅ Regla R3 disparada para `chrome` y `hermes` (procesos con red no en baseline).
- ✅ OUTBOUND marcado en rojo en tabla de Conexiones.
- ✅ `status` refleja el escaneo persistido (store SQLite).

## Pendiente de coordinación

- Reemplazar `config.py` / `store.py` (stubs) por entregas definitivas de Builder A.
- (Opcional) añadir `pyproject.toml` con `package-mode=false` y script
  `centinela = "centinela.cli:main"` para ejecutar sin `PYTHONPATH=src`.
