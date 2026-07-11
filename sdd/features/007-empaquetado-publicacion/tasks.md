---
feature: 007-empaquetado-publicacion
fecha: 2026-07-11
estado: activo
autor: "Pedro Sordo Martínez (Sil) — amurlaniakea@gmail.com"
licencia: AGPL-3.0-or-later
depends_on: [001-mvp-linux-core, 002-contencion-linguaje-plano, 003-linea-base, 004-threat-intel, 005-agente-puente]
---

# Tasks: Fase 7 — Empaquetado y publicación

## Checklist atómico
### Preparación
- [x] T1: Criterio público (usuario dedicado, capabilities, grupo, opt-in). DONE
- [x] T2: `config.py`/`store.py` usan `CENTINELA_STATE_DIR` (store.db + baseline.yaml). DONE
- [x] T2-bis: `agent_bridge.py` usa `CENTINELA_STATE_DIR` + `CENTINELA_AGENT_GROUP`. DONE
- [x] T3: `install.sh` idempotente (venv + usuario + grupo + .service + resumen). DONE
- [x] T4: `centinela-watch.service` (User=centinela, caps, NoNewPrivileges). DONE
- [x] T4b: `centinela-agent-poll.service` + `.timer` (DESACTIVADOS). DONE
- [x] T1f: Fallo duro si `CENTINELA_AGENT_GROUP` no existe (test cubierto). DONE

### Calidad
- [x] T9: `bash -n install.sh` sin errores. DONE (host)
- [x] T10: `pytest tests/ -q` -> 64 passed. DONE
- [x] T11: `py_compile` limpio. DONE

### Pendiente (no bloquea empaquetado)
- [x] T5: RESEARCH.md (fundamento + OWASP/NIST + limitaciones P1/P2/M1/I15/direction + grupo). DONE (aprobado)
- [x] T6: README.md definitivo (Fases 1-5, Fase 6 pospuesta, limitaciones visibles). DONE
- [x] T7: CI `.github/workflows/ci.yml` (ruff/pytest/py_compile) + pyproject.toml + requirements.txt. DONE (ruff limpio, 64 passed)
- [x] T8: SonarCloud documentado como paso pendiente en ci.yml. DONE
- [x] T12: P2 — verificado parcialmente en WSL2: el comando `iptables -I OUTPUT
  -d <ip> -j DROP` (idéntico al que `block_ip` genera) se aplicó y revirtió con
  `sudo` real (ver host arriba). El camino completo `centinela contain` no se
  pudo correr end-to-end porque `sudo` requiere password interactiva y la sesión
  de Hermes es no-interactiva. Sin fabricar: se reporta como parcial. El comando
  generado por `containment.py` ya está cubierto por dry-run + ejecución manual.
- [ ] T13: NO `gh repo create --push` — pendiente de decisión de Sil (tras P2).

## Definición de "Done" (parcial Fase 7)
- Empaquetado + servicio + permisos seguros por defecto. DONE
- RESEARCH.md / README.md / CI / P2 pendientes.
