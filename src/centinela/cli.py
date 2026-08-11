# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""CLI de Centinela.

Subcomandos:
  * ``scan``  — escaneo puntual: puertos, conexiones y hallazgos (rich).
  * ``watch`` — bucle de escaneo con intervalo configurable.
  * ``status`` — último escaneo almacenado.

Uso:  python3 -m centinela.cli scan [--json]
      python3 -m centinela.cli watch [--interval N]
      python3 -m centinela.cli status
"""
from __future__ import annotations

import argparse
import json
import time

from rich.console import Console
from rich.table import Table

import centinela.agent_bridge as agent_bridge
import centinela.store as store
from centinela.agent_bridge import (
    apply_if_confirmed,
    read_confirmations,
    write_notify,
)
from centinela.baseline import diff as baseline_diff
from centinela.baseline import load as baseline_load
from centinela.baseline import propose as baseline_propose
from centinela.baseline import save as baseline_save
from centinela.containment import apply_containment, propose_containment
from centinela.engine import Finding, evaluate
from centinela.explain import explain
from centinela.sensors import net, proc

console = Console()


def _print_ports(ports) -> None:
    table = Table(title="Puertos en escucha", show_lines=False)
    table.add_column("Puerto", justify="right", style="cyan")
    table.add_column("Proto", style="magenta")
    table.add_column("Dirección", style="green")
    table.add_column("Proceso", style="yellow")
    for p in ports:
        table.add_row(
            str(p.port),
            str(p.proto),
            str(p.addr),
            str(p.process or f"pid {p.pid}" if p.pid else "—"),
        )
    console.print(table)


def _print_conns(conns) -> None:
    table = Table(title="Conexiones", show_lines=False)
    table.add_column("Remoto (ip:port)", justify="left", style="cyan")
    table.add_column("Dirección", style="magenta")
    table.add_column("Proceso", style="yellow")
    table.add_column("Estado", style="green")
    for c in conns:
        remote = f"{c.remote_ip}:{c.remote_port}"
        proc_label = c.process or (f"pid {c.pid}" if c.pid else "desconocido")
        direction = c.direction
        if getattr(c, "is_external", False) and direction == "outbound":
            direction = f"[red]{direction.upper()}[/red]"
        table.add_row(remote, direction, proc_label, c.state)
    console.print(table)


def _print_findings(findings: list[Finding]) -> None:
    table = Table(title="Hallazgos", show_lines=False)
    table.add_column("Severidad", justify="left")
    table.add_column("Tipo", style="magenta")
    table.add_column("Resumen", style="yellow")
    sev_style = {
        "high": "[red]high[/red]",
        "medium": "[yellow]medium[/yellow]",
        "low": "[blue]low[/blue]",
        "info": "[dim]info[/dim]",
    }
    for f in findings:
        table.add_row(sev_style.get(f.severity, f.severity), f.kind, f.summary)
    console.print(table)


def _do_scan(args) -> list[Finding]:
    ports = net.collect_listening_ports()
    conns = net.collect_connections()
    procs = proc.collect_processes()

    # Cruzar has_net: marcar ProcInfo.has_net si su pid aparece en conns.
    pids_with_net = {c.pid for c in conns if c.pid}
    for p in procs:
        p.has_net = p.pid in pids_with_net

    baseline = baseline_load()
    from centinela.threat_intel import load_iocs

    # IOCs offline: en watch se fuerza True (cmd_watch setea args.threat_intel);
    # en scan solo si el usuario pasa --threat-intel. Siempre offline, sin red.
    iocs = load_iocs() if getattr(args, "threat_intel", False) else None
    findings = evaluate(conns, procs, baseline, iocs)

    # Detectar cambios respecto a la línea base (procesos nuevos/ausentes).
    changes = baseline_diff(baseline, procs)
    for change in changes:
        findings.append(
            Finding(
                ts=time.time(),
                severity="low",
                kind="baseline_change",
                summary=change,
                detail=change,
                raw="",
                pid=None,
                remote_ip=None,
            )
        )

    store.init_store()
    for f in findings:
        store.log_event(f)

    if getattr(args, "json", False):
        payload = {
            "ports": [
                {
                    "port": p.port,
                    "proto": p.proto,
                    "addr": p.addr,
                    "pid": p.pid,
                    "process": p.process,
                }
                for p in ports
            ],
            "connections": [
                {
                    "remote_ip": c.remote_ip,
                    "remote_port": c.remote_port,
                    "direction": c.direction,
                    "process": c.process,
                    "pid": c.pid,
                    "state": c.state,
                    "is_external": c.is_external,
                }
                for c in conns
            ],
            "findings": [f.as_dict() for f in findings],
        }
        console.print_json(json.dumps(payload, indent=2))
    else:
        _print_ports(ports)
        _print_conns(conns)
        _print_findings(findings)
    return findings


def cmd_scan(args) -> None:
    _do_scan(args)


def cmd_status(args) -> None:
    last = store.get_last_scan()
    if last is None:
        console.print("[yellow]sin escaneos[/yellow]")
        return
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last["ts"]))
    console.print(
        f"[green]Último escaneo:[/green] {ts}  "
        f"([cyan]{last['n_events']}[/cyan] eventos)"
    )


def _finding_from_dict(d: dict) -> Finding:
    return Finding(
        ts=d["ts"],
        severity=d["severity"],
        kind=d["kind"],
        summary=d["summary"],
        detail=d.get("detail", ""),
        raw="",
        pid=d.get("pid"),
        remote_ip=d.get("remote_ip"),
    )


def cmd_contain(args) -> None:
    """Propone y aplica contención SOLO con confirmación humana.

    Flujo: lee el último hallazgo del kind pedido (--kind), muestra el plan
    en lenguaje plano, y pide 'y'/'n'. Sin --yes, nunca ejecuta nada.
    --dry-run muestra qué haría sin tocar el sistema.
    """
    kind = getattr(args, "kind", "posible_c2")
    rec = store.get_last_finding_by_kind(kind)
    if rec is None:
        console.print(f"[yellow]No hay hallazgos de tipo '{kind}'[/yellow]")
        return
    f = _finding_from_dict(rec)

    plan = propose_containment(f)
    console.print(plan)

    if getattr(args, "dry_run", False):
        console.print("[dim]— dry-run: no se ejecuta ninguna acción —[/dim]")
        return

    if getattr(args, "yes", False):
        confirmed = True
    else:
        try:
            resp = input("¿Aplicar contención? [y/N] ").strip().lower()
        except EOFError:
            console.print(
                "[red]No se puede pedir confirmación (stdin no interactivo).[/red] "
                "Usa --yes (si confías) o --dry-run."
            )
            return
        confirmed = resp in ("y", "yes", "s", "si")

    if not confirmed:
        console.print("[yellow]Contención cancelada por el usuario.[/yellow]")
        return

    try:
        result = apply_containment(f, yes=True)
    except (PermissionError, RuntimeError, ValueError) as e:
        console.print(f"[red]Error al aplicar contención:[/red] {e}")
        return

    if result is None:
        console.print("[yellow]No hay acción de contención para este hallazgo.[/yellow]")
        return

    console.print(
        f"[green]Contención aplicada:[/green] {result.action} -> {result.target}"
    )
    console.print(f"[cyan]Para revertir:[/cyan] {result.reverse}")


def cmd_explain(args) -> None:
    """Explica el último hallazgo de un kind en lenguaje plano."""
    kind = getattr(args, "kind", "posible_c2")
    rec = store.get_last_finding_by_kind(kind)
    if rec is None:
        console.print(f"[yellow]No hay hallazgos de tipo '{kind}'[/yellow]")
        return
    f = _finding_from_dict(rec)
    console.print(explain(f))


def cmd_learn(args) -> None:
    """Escanea el estado actual y propone una línea base (no la guarda)."""
    ports = net.collect_listening_ports()
    procs = proc.collect_processes()
    pids_with_net = {c.pid for c in net.collect_connections() if c.pid}
    for p in procs:
        p.has_net = p.pid in pids_with_net
    proposed = baseline_propose(procs, ports)
    console.print("[green]Línea base propuesta (no guardada):[/green]")
    console.print(f"  Procesos conocidos: {list(proposed['known_processes'].keys())}")
    console.print(f"  Puertos conocidos: {proposed['known_ports']}")
    console.print(
        "[dim]Para guardarla, ejecuta 'centinela baseline commit' (requiere "
        "confirmación).[/dim]"
    )


def cmd_baseline_commit(args) -> None:
    """Guarda la línea base propuesta SOLO tras confirmación humana.

    Muestra el contenido propuesto ANTES de preguntar, para que el usuario
    confirme sobre lo que realmente se va a guardar (no a ciegas). Re-escanea
    en este mismo momento, así lo que se muestra es exactamente lo que se
    guardaría (no lo visto en `learn` minutos antes).
    """
    ports = net.collect_listening_ports()
    procs = proc.collect_processes()
    pids_with_net = {c.pid for c in net.collect_connections() if c.pid}
    for p in procs:
        p.has_net = p.pid in pids_with_net
    proposed = baseline_propose(procs, ports)

    # Mostrar siempre qué se va a guardar (antes de confirmar o en dry-run).
    console.print("[green]Línea base a guardar:[/green]")
    console.print(f"  Procesos conocidos: {list(proposed['known_processes'].keys())}")
    console.print(f"  Puertos conocidos: {proposed['known_ports']}")

    if getattr(args, "dry_run", False):
        console.print("[dim]— dry-run: no se guarda la base —[/dim]")
        return

    if getattr(args, "yes", False):
        confirmed = True
    else:
        try:
            resp = input("¿Guardar esta línea base? [y/N] ").strip().lower()
        except EOFError:
            console.print(
                "[red]No se puede pedir confirmación (stdin no interactivo).[/red] "
                "Usa --yes o --dry-run."
            )
            return
        confirmed = resp in ("y", "yes", "s", "si")

    if not confirmed:
        console.print("[yellow]Línea base NO guardada.[/yellow]")
        return
    baseline_save(proposed)
    console.print("[green]Línea base guardada en ~/.centinela/baseline.yaml[/green]")


def cmd_baseline_show(args) -> None:
    """Muestra la línea base actual desde disco."""
    b = baseline_load()
    if not b:
        console.print("[yellow]Sin línea base (baseline.yaml vacío/inexistente).[/yellow]")
        return
    console.print("[green]Línea base actual:[/green]")
    console.print(f"  Procesos conocidos: {list(b.get('known_processes', {}).keys())}")
    console.print(f"  Puertos conocidos: {b.get('known_ports', {})}")


def cmd_notify(args) -> None:
    """Escribe el último hallazgo accionable en outbox.jsonl para el agente.

    Centinela NO actúa: el agente de IA de la PC debe leer outbox.jsonl,
    decidir y escribir su confirmación en inbox.jsonl. Ver Fase 5.
    """
    kind = getattr(args, "kind", "posible_c2")
    rec = store.get_last_finding_by_kind(kind)
    if rec is None:
        console.print(f"[yellow]No hay hallazgos de tipo '{kind}'[/yellow]")
        return
    f = _finding_from_dict(rec)
    msg = write_notify(f)
    # I15: marca la fila YA EXISTENTE del scan con notify_id, no inserta una
    # segunda. Usa ts para fijar la fila exacta que get_last_finding_by_kind
    # devolvió.
    store.set_notify_id(f.kind, msg["id"], ts=rec.get("ts"))
    console.print(
        f"[green]Notificación escrita en outbox.jsonl[/green] (id={msg['id']}).\n"
        f"[dim]El agente debe confirmar en inbox.jsonl para contener.[/dim]"
    )


def cmd_agent_poll(args) -> None:
    """Lee confirmaciones del agente desde inbox.jsonl y aplica contención.

    SOLO si la confirmación dice ``confirm: true`` Y su ``ref_id`` corresponde
    a un hallazgo REALMENTE notificado por Centinela (registrado en
    notified.jsonl) y no consumido. Sin esas validaciones, cualquier proceso
    local podría inyectar {"confirm":true} y Centinela (con sudo) actuaría sin
    aprobación real del agente. Es el mismo principio que 'contain --yes' pero
    disparado por el agente local (sin red, sin credenciales).
    """
    confirms = read_confirmations(path=agent_bridge.INBOX)
    if not confirms:
        console.print("[yellow]Sin confirmaciones del agente en inbox.jsonl.[/yellow]")
        return
    confirmed = [c for c in confirms if c.get("confirm")]
    if not confirmed:
        console.print("[yellow]El agente no confirmó ninguna contención.[/yellow]")
        return

    # Valida ref_id contra lo realmente notificado (anti-falsificación local).
    from centinela.agent_bridge import is_consumed, is_notified

    valid = [
        c for c in confirmed
        if is_notified(c.get("ref_id")) and not is_consumed(c.get("ref_id"))
    ]
    if not valid:
        console.print(
            "[red]Ninguna confirmación válida.[/red] El ref_id no corresponde a "
            "un hallazgo notificado por Centinela, o ya fue aplicada. Sin "
            "confirmación real del agente, Centinela NO actúa."
        )
        return

    # Recupera el hallazgo EXACTO por su notify_id (no 'el último del kind').
    # Esto cierra el hueco: la contención se aplica contra el hallazgo que el
    # agente vio y aprobó, no contra otro del mismo tipo que apareció después.
    c = valid[0]
    rec = store.get_finding_by_notify_id(c.get("ref_id"))
    if rec is None:
        console.print(
            f"[red]Confirmación rechazada:[/red] no hay hallazgo con id "
            f"{c.get('ref_id')} en el store. Centinela NO actúa."
        )
        return
    f = _finding_from_dict(rec)
    try:
        result = apply_if_confirmed(f, c, dry_run=getattr(args, "dry_run", False))
    except (PermissionError, RuntimeError, ValueError) as e:
        console.print(f"[red]Error al aplicar contención:[/red] {e}")
        return
    if result is None:
        console.print("[yellow]Confirmación rechazada (ref_id inválido o ya aplicada).[/yellow]")
        return
    console.print(
        f"[green]Contención aplicada por agente:[/green] {result.action} -> {result.target}"
    )
    console.print(f"[cyan]Para revertir:[/cyan] {result.reverse}")


def cmd_watch(args) -> None:
    # En watch (vigilancia continua, el modo principal del producto) las IOCs
    # offline se aplican SIEMPRE: son offline y sin coste de red. El flag
    # --threat-intel queda reservado para el feed online opcional (Fase 4+).
    args.threat_intel = True
    console.print(
        f"[green]Modo vigilancia activo[/green] "
        f"(intervalo {args.interval}s). Ctrl-C para salir.\n"
    )
    try:
        while True:
            findings = _do_scan(args)
            actionable = [f for f in findings if f.severity in ("medium", "high")]
            for f in actionable:
                console.print(
                    f"\n[red]ALERTA:[/red] {f.severity.upper()} — {f.summary}"
                )
                console.print(explain(f))
                console.print(
                    "[dim]Para contener: 'centinela contain --kind "
                    f"{f.kind}' (requiere confirmación). Centinela NO actúa "
                    "solo.[/dim]"
                )
            console.print(f"[dim]— esperando {args.interval}s —[/dim]\n")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Vigilancia detenida.[/yellow]")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="centinela",
        description="Centinela — centinela de ciberseguridad personal (Linux/WSL).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Escaneo puntual de puertos/conexiones/hallazgos.")
    p_scan.add_argument("--json", action="store_true", help="Salida en JSON.")
    p_scan.add_argument(
        "--threat-intel", action="store_true",
        help="Cruza conexiones contra IOCs offline (data/ioc.yaml).",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_watch = sub.add_parser("watch", help="Vigilancia en bucle (alertas + explicación).")
    p_watch.add_argument(
        "--interval", type=float, default=5.0, help="Segundos entre escaneos (def. 5.0)."
    )
    p_watch.add_argument(
        "--threat-intel", action="store_true",
        help="(reservado) feed online opcional; en watch las IOCs offline ya aplican.",
    )
    p_watch.set_defaults(func=cmd_watch)

    p_status = sub.add_parser("status", help="Muestra el último escaneo almacenado.")
    p_status.set_defaults(func=cmd_status)

    p_contain = sub.add_parser(
        "contain", help="Propone y aplica contención (REQUIERE confirmación)."
    )
    p_contain.add_argument(
        "--kind", default="posible_c2",
        help="Tipo de hallazgo a contener (def. posible_c2).",
    )
    p_contain.add_argument(
        "--yes", action="store_true",
        help="Aplicar sin preguntar (solo si confías; sigue requiriendo sudo).",
    )
    p_contain.add_argument(
        "--dry-run", action="store_true",
        help="Mostrar qué haría sin ejecutar nada.",
    )
    p_contain.set_defaults(func=cmd_contain)

    p_explain = sub.add_parser(
        "explain", help="Explica el último hallazgo en lenguaje claro."
    )
    p_explain.add_argument(
        "--kind", default="posible_c2",
        help="Tipo de hallazgo a explicar (def. posible_c2).",
    )
    p_explain.set_defaults(func=cmd_explain)

    p_notify = sub.add_parser(
        "notify", help="Escribe el último hallazgo en outbox.jsonl (para el agente)."
    )
    p_notify.add_argument(
        "--kind", default="posible_c2",
        help="Tipo de hallazgo a notificar (def. posible_c2).",
    )
    p_notify.set_defaults(func=cmd_notify)

    p_poll = sub.add_parser(
        "agent-poll", help="Lee confirmaciones del agente y aplica contención."
    )
    p_poll.add_argument(
        "--kind", default="posible_c2",
        help="Tipo de hallazgo a aplicar si el agente confirma (def. posible_c2).",
    )
    p_poll.add_argument(
        "--dry-run", action="store_true",
        help="Mostrar qué haría sin ejecutar la contención.",
    )
    p_poll.set_defaults(func=cmd_agent_poll)

    p_learn = sub.add_parser(
        "learn", help="Propone una línea base desde el estado actual (no guarda)."
    )
    p_learn.set_defaults(func=cmd_learn)

    p_baseline = sub.add_parser("baseline", help="Gestiona la línea base.")
    p_baseline_sub = p_baseline.add_subparsers(dest="baseline_cmd", required=True)
    p_bc = p_baseline_sub.add_parser("commit", help="Guarda la base (requiere confirmación).")
    p_bc.add_argument("--yes", action="store_true", help="Guardar sin preguntar.")
    p_bc.add_argument("--dry-run", action="store_true", help="Mostrar qué haría sin guardar.")
    p_bc.set_defaults(func=cmd_baseline_commit)
    p_bs = p_baseline_sub.add_parser("show", help="Muestra la base actual.")
    p_bs.set_defaults(func=cmd_baseline_show)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
