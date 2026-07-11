---
feature: 002-contencion-linguaje-plano
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core]
---

# Plan — Fase 2: Contención con confirmación + lenguaje plano

## Enfoque
Nuevo módulo `containment.py` con funciones puras y reversibles (`block_ip`, `kill_proc`,
`close_listener`), cada una con su `reverse_*`. Un orquestador `propose_containment(finding)`
que genera un plan en lenguaje plano y pide confirmación (stdin o flag `--yes`). El CLI
gana `contain`, `explain`, y `watch` se amplía para ofrecer contención interactiva.

## Estructura
```
src/centinela/
  containment.py        # block_ip/kill_proc/close_listener + reverse_*
  explain.py            # explain(finding) -> str en español plano
  cli.py                # + comandos contain / explain; watch ampliado
tests/
  test_containment.py   # dry-run, confirmación n/y, reversión
  test_explain.py       # texto plano legible
```

## Contratos
- `containment.block_ip(ip:str, dry_run:bool=False) -> dict` → devuelve
  `{"action": "block_ip", "ip": ip, "reverse": "comando para deshacer", "applied": bool}`.
  Detecta backend (iptables vs nft) y eleva `PermissionError` si sin sudo.
- `containment.kill_proc(pid:int, dry_run:bool=False) -> dict` → `reverse` = cómo
  reanudar (si aplica) o nota de que requiere reinicio manual.
- `containment.close_listener(port:int, proto:str, dry_run:bool=False) -> dict`.
- `propose_containment(f:Finding) -> str` → texto plano en español describiendo QUÉ se
  haría y PIDIRÍA confirmación. La ejecución real la hace `apply_containment(f, yes:bool)`.
- `explain.explain(f:Finding) -> str` → explicación en lenguaje claro.

## Testing
- Unit: `apply_containment` con `dry_run=True` no ejecuta nada; con confirmación simulada
  `n` no ejecuta; con `y` ejecuta y registra. Usar `unittest.mock` para `subprocess.run`.
- Unit: `explain` devuelve string no vacío y sin términos crípticos (assert básico de
  legibilidad: contiene palabras clave en español, longitud razonable).

## Orden de implementación
1. `containment.py` (funciones + reverse + detección backend + dry-run).
2. `explain.py`.
3. CLI `contain`/`explain` + `watch` interactivo.
4. Tests T1-T4.
5. Integración + verificación AC1-AC6.

## Riesgos y mitigaciones
- Sin sudo: `block_ip`/`kill_proc` elevan `PermissionError` con mensaje "ejecuta con sudo".
- Backend firewall desconocido: detectar `iptables`/`nft` en PATH; si ninguno, error claro.
- Confirmación: SIEMPRE vía input o `--yes` explícito; nunca por defecto.
