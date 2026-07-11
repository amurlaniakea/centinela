# Informe Builder A — Scaffolding + Store (Centinela)

**Fecha:** 2026-07-11
**Builder:** A (scaffolding + store)
**Entorno:** Linux/WSL, Python 3.12.3
**Ruta:** `/home/sil/centinela/`

## Archivos creados

| Archivo | Rol |
|---------|-----|
| `/home/sil/centinela/pyproject.toml` | Proyecto setuptools, layout `src/`, `package-mode=false` (vía `[tool.setuptools]`), deps `rich`+`pyyaml`, dev `pytest`, script `centinela = centinela.cli:main`. |
| `/home/sil/centinela/src/centinela/__init__.py` | `__version__ = "0.1.0"` |
| `/home/sil/centinela/src/centinela/config.py` | `load_config()` y `ensure_dirs()`; carga `~/.centinela/config.yaml` o escribe defaults. |
| `/home/sil/centinela/src/centinela/store.py` | `init_store()`, `log_event(finding)`, `get_last_scan()`, y la dataclass `Finding`. |

> NOTA: No se tocaron sensores, engine ni `cli.py` (responsabilidad de Builders B/C). `cli:main` está declarado en `pyproject.toml` pero el módulo `cli.py` aún no existe; por eso la verificación oficial se limita a importar el paquete y probar `config`/`store`.

## Decisiones de diseño (contratos de interfaz)

- **Dataclass `Finding`** definida en `store.py` con los campos exactos del contrato
  (`spec.md` → Contratos de datos): `ts`, `severity`, `kind`, `summary`, `detail`.
  Se añadió `raw` (default `""`) para alinearse con la definición completa del spec;
  `raw` NO se persiste como columna (la tabla `events` solo tiene las 5 columnas
  requeridas: `id, ts, severity, kind, summary, detail`).
- **`config.load_config()`** devuelve siempre un dict completo sobre `DEFAULTS`
  (`interval=5`, `log_level="INFO"`, `threat_intel_online=false`,
  `baseline_dir="~/.centinela/baseline"`), creando el archivo y el directorio si faltan.
- **`config.ensure_dirs()`** crea `~/.centinela` y el `baseline_dir` expandido.
- **`store.init_store()`** abre/crea `~/.centinela/store.db` y garantiza el schema.
- **`store.get_last_scan()`** → `{"ts": <float>, "n_events": <int>}` o `None` si vacío.
- Layout `src/` con `pip install -e .` dentro del venv para que
  `python3 -m centinela.cli` funcione cuando Builder C entregue `cli.py`.

## Verificación (raw stdout)

Comando ejecutado (dentro de `.venv`):
```
python -m py_compile src/centinela/__init__.py src/centinela/config.py src/centinela/store.py
python /tmp/check_a.py
```

Salida:
```
PYCOMPILE_OK
== load_config ==
config: {'interval': 5, 'log_level': 'INFO', 'threat_intel_online': False, 'baseline_dir': '~/.centinela/baseline'}
== ensure_dirs ==
dirs ensured
== init_store ==
store path: /home/sil/.centinela/store.db exists: True
== log_event (ficticio) ==
inserted row id: 1
== get_last_scan ==
last scan: {'ts': 1783731163.3009982, 'n_events': 1}
== OK ==
```

Verificación adicional (import de versión):
```
$ python -c "import centinela; print(centinela.__version__)"
0.1.0
```

## Estado del store tras la verificación

Tras el `log_event` de prueba se vació la tabla `events` (DELETE) para dejar el
store limpio para los Builders siguientes:

```
remaining rows: 0
```

## Conclusión

- T1–T4 completados y verificados.
- El paquete es importable, `config` y `store` funcionan contra SQLite real.
- `pyproject.toml` queda listo para que `python3 -m centinela.cli` funcione en
  cuanto Builder C entregue `cli.py`.
- No se usaron `--break-system-packages`; todo dentro de `/home/sil/centinela/.venv`.
