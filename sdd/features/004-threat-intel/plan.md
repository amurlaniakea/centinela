---
feature: 004-threat-intel
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base]
---

# Plan — Fase 4: Threat Intelligence (híbrido)

## Enfoque
Nuevo módulo `threat_intel.py`: carga IOCs offline desde `data/ioc.yaml`
(versionado en repo, sin red). `evaluate()` eleva a `high` los hallazgos cuyo
`remote_ip` coincida con un IOC conocido. Feed online opcional tras contrato
`ThreatIntelFeed` (stub, desactivado por defecto).

## Estructura
```
src/centinela/
  threat_intel.py      # load_iocs(), match_ip(), ThreatIntelFeed (stub)
  data/ioc.yaml        # IOCs offline empaquetados
tests/
  test_threat_intel.py # match offline + elevación + stub online
```

## Contratos
- `load_iocs() -> dict` — lee `data/ioc.yaml` (offline, sin red).
- `match_ip(ip, iocs) -> dict | None` — devuelve el IOC si la IP coincide.
- `evaluate(conns, procs, baseline, iocs)` — si `remote_ip` coincide con IOC,
  el `posible_c2` (R2) se eleva a `high` y el summary indica la fuente.
- `ThreatIntelFeed` (stub): `fetch() -> dict` que NO hace red (raise NotImplementedError
  o devuelve {}); se documenta que Fase 4+ lo implementa.

## Testing
- Unit: `match_ip` acierta/erra; `evaluate` eleva a high con IOC; no eleva sin IOC.

## Orden
1. `threat_intel.py` (load/match/stub).
2. `data/ioc.yaml` con 1-2 IOCs de ejemplo (IPs de documentación, no reales en producción).
3. CLI flag `--threat-intel` (usa IOCs offline).
4. Tests T1-T4.
5. Integración + AC1-AC5.

## Riesgos
- IOC mal formado → load captura y devuelve {} con aviso.
- Elevar a high falsamente → IOCs son conocidos/conservadores.
