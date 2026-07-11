#!/usr/bin/env bash
#
# install.sh — Instalador de Centinela (Fase 7).
#
# Criterio de seguridad (Sil / publicación pública):
#   * Usuario de sistema dedicado `centinela` (NO root, NO el usuario instalador).
#   * Grupo `centinela-agent` para el puente de agente (Fase 5). El agente de IA
#     de cada persona se añade a ese grupo manualmente.
#   * Contención automática OPT-IN: el timer agent-poll NO se activa solo.
#   * Idempotente: se puede correr varias veces sin romper.
#
# Uso: sudo ./install.sh
set -euo pipefail

INSTALL_ROOT="/opt/centinela"
VENV="$INSTALL_ROOT/venv"
STATE_DIR="/var/lib/centinela"
AGENT_GROUP="centinela-agent"
SERVICE_USER="centinela"

echo "== Centinela installer =="

# Paso 0: precondiciones
if [[ $EUID -ne 0 ]]; then
    echo "ERROR: debes correr install.sh como root (sudo ./install.sh)." >&2
    exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
    echo "ERROR: systemd no está disponible en este sistema." >&2
    exit 1
fi

# Paso 1: grupo centinela-agent (idempotente)
if ! getent group "$AGENT_GROUP" >/dev/null; then
    groupadd --system "$AGENT_GROUP"
    echo "  + grupo $AGENT_GROUP creado"
else
    echo "  = grupo $AGENT_GROUP ya existe"
fi

# Paso 2: usuario centinela (idempotente) + miembro de centinela-agent
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    echo "  + usuario $SERVICE_USER creado"
else
    echo "  = usuario $SERVICE_USER ya existe"
fi
if ! id -nG "$SERVICE_USER" | tr ' ' '\n' | grep -qx "$AGENT_GROUP"; then
    usermod -aG "$AGENT_GROUP" "$SERVICE_USER"
    echo "  + $SERVICE_USER añadido a $AGENT_GROUP"
else
    echo "  = $SERVICE_USER ya es miembro de $AGENT_GROUP"
fi

# Paso 3: venv + dependencias
echo "  * creando venv en $VENV"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet --upgrade pip
if [[ -f requirements.txt ]]; then
    "$VENV/bin/pip" install --quiet -r requirements.txt
fi
"$VENV/bin/pip" install --quiet -e .

# Paso 4: directorio de estado con permisos de grupo
install -d -m 0770 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$STATE_DIR"
install -d -m 0770 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$STATE_DIR/agent"
echo "  * estado en $STATE_DIR (0770 $SERVICE_USER:$AGENT_GROUP)"

# Paso 5: copiar unidades systemd (DESACTIVADAS salvo watch)
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/src/centinela/data" && pwd)"
install -m 0644 "$SRC_DIR/centinela-watch.service" /etc/systemd/system/
install -m 0644 "$SRC_DIR/centinela-agent-poll.service" /etc/systemd/system/
install -m 0644 "$SRC_DIR/centinela-agent-poll.timer" /etc/systemd/system/
systemctl daemon-reload
echo "  * unidades copiadas a /etc/systemd/system/"

# Paso 6: habilitar watch (solo alerta; sin contención automática)
systemctl enable --now centinela-watch.service
echo "  * centinela-watch activado (solo alerta)"

# Paso 7: resumen final
cat <<EOF

== Resumen de instalación ==
  Usuario del servicio : $SERVICE_USER (sin home, sin login)
  Grupo agente         : $AGENT_GROUP
  Estado persistente   : $STATE_DIR (permisos 0770 $SERVICE_USER:$AGENT_GROUP)
  Venv                 : $VENV
  Watch                : ACTIVO (solo vigila y avisa; NO contiene)

== Contención automática es OPT-IN (no se activó) ==
  Para que el agente de IA pueda confirmar contenciones, añade su usuario al
  grupo (reemplaza <tu_usuario_agente> por quien corre tu agente):
      sudo usermod -aG $AGENT_GROUP <tu_usuario_agente>

  Luego, para activar la contención automática por agente (CADA 30s):
      sudo systemctl enable --now centinela-agent-poll.timer

  AVISO: al activar agent-poll, Centinela puede BLOQUEAR TRÁFICO o MATAR
  PROCESOS de tu sistema si el agente confirma una contención. Hazlo solo si
  entiendes el riesgo. Sin ese paso, Centinela nunca contiene nada solo.

== Auditoría de tu instalación ==
  Estado de la unidad : systemctl status centinela-watch
  Logs del daemon     : journalctl -u centinela-watch
  Permisos del estado: ls -ld $STATE_DIR $STATE_DIR/agent
EOF
