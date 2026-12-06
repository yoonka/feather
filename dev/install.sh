#!/bin/sh
set -eu

# ── Feather Mail installer ─────────────────────────────
# Ships inside the release tarball. Run from the extracted directory:
#   sudo ./install.sh          # install with defaults
#   sudo ./install.sh remove   # uninstall (preserves config & logs)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Defaults — override with env vars.
# Default user is root because Feather needs to bind to privileged ports
# (25, 465, 587). Set FEATHER_USER to a non-root user only if you've arranged
# for unprivileged port access (e.g. mac_portacl, sysctl reservedhigh, or a
# port redirector).
FEATHER_USER="${FEATHER_USER:-root}"
FEATHER_LOG="${FEATHER_LOG:-/var/log/feather}"

UNAME="$(uname -s)"
case "$UNAME" in
  FreeBSD)
    FEATHER_GROUP="${FEATHER_GROUP:-wheel}"
    FEATHER_PREFIX="${FEATHER_PREFIX:-/usr/local}"
    FEATHER_CONF="${FEATHER_CONF:-${FEATHER_PREFIX}/etc/feather}"
    ;;
  *)
    FEATHER_GROUP="${FEATHER_GROUP:-root}"
    FEATHER_PREFIX="${FEATHER_PREFIX:-/opt}"
    FEATHER_CONF="${FEATHER_CONF:-/etc/feather}"
    ;;
esac

INSTALL_DIR="${FEATHER_PREFIX}/feather"

# ── Helpers ─────────────────────────────────────────────

info()  { printf "\033[1;34m=>\033[0m %s\n" "$1"; }
ok()    { printf "\033[1;32m=>\033[0m %s\n" "$1"; }
warn()  { printf "\033[1;33m=>\033[0m %s\n" "$1"; }
err()   { printf "\033[1;31m=>\033[0m %s\n" "$1" >&2; exit 1; }

need_root() {
  [ "$(id -u)" -eq 0 ] || err "This script must be run as root."
}

# ── Create system user ──────────────────────────────────

create_user() {
  # Nothing to do when running as root.
  [ "$FEATHER_USER" = "root" ] && return 0

  case "$UNAME" in
    FreeBSD)
      if ! pw usershow "$FEATHER_USER" >/dev/null 2>&1; then
        info "Creating user $FEATHER_USER"
        pw adduser "$FEATHER_USER" -d /nonexistent -s /usr/sbin/nologin -c "Feather Mail"
      fi
      ;;
    *)
      if ! id -u "$FEATHER_USER" >/dev/null 2>&1; then
        info "Creating user $FEATHER_USER"
        useradd --system --no-create-home --shell /usr/sbin/nologin "$FEATHER_USER"
      fi
      ;;
  esac
}

# ── Install service file ────────────────────────────────

install_service() {
  case "$UNAME" in
    FreeBSD)
      info "Installing rc.d script"
      install -d -m 0755 "${FEATHER_PREFIX}/etc/rc.d"
      install -m 0555 "${SCRIPT_DIR}/feather.rc" "${FEATHER_PREFIX}/etc/rc.d/feather"
      ;;
    *)
      info "Installing systemd unit"
      install -m 0644 "${SCRIPT_DIR}/feather.service" /etc/systemd/system/feather.service
      systemctl daemon-reload
      ;;
  esac
}

# ── Remove service file ─────────────────────────────────

remove_service() {
  case "$UNAME" in
    FreeBSD)
      service feather stop 2>/dev/null || true
      rm -f "${FEATHER_PREFIX}/etc/rc.d/feather"
      ;;
    *)
      systemctl stop feather 2>/dev/null || true
      systemctl disable feather 2>/dev/null || true
      rm -f /etc/systemd/system/feather.service
      systemctl daemon-reload
      ;;
  esac
}

# ── Install ─────────────────────────────────────────────

do_install() {
  need_root

  if [ ! -f "${SCRIPT_DIR}/bin/feather" ]; then
    err "bin/feather not found. Run this script from inside the extracted release directory."
  fi

  create_user

  # Stop any running instance before overwriting binaries — otherwise cp will
  # fail with "Text file busy" on epmd / beam.smp from a previous install.
  if [ -x "${INSTALL_DIR}/bin/feather" ]; then
    info "Stopping running feather (if any)"
    # The service stops the BEAM with SIGTERM; `feather stop` would need the
    # Erlang distribution, which the service files leave off.
    case "$UNAME" in
      FreeBSD) service feather onestop >/dev/null 2>&1 || true ;;
      Linux)   systemctl stop feather >/dev/null 2>&1 || true ;;
    esac
    # An epmd that an earlier version started with the distribution on
    # outlives its node -- it is a daemon that deliberately outlives every
    # node it registered -- and keeps erts-*/bin/epmd open, so the copy below
    # would fail with "Text file busy"; so would a BEAM started by hand.
    # Match by install path, unanchored: inside a jail the kernel reports these
    # argv values with a prefix ("/_/usr/local/feather/erts-.../bin/epmd"), so
    # an anchored pattern matches nothing and leaves epmd alive.
    pkill -f "${INSTALL_DIR}/erts-" >/dev/null 2>&1 || true

    # Wait for the kernel to release the executables rather than assuming a
    # fixed delay is enough, then escalate to SIGKILL for anything left.
    i=0
    while pgrep -f "${INSTALL_DIR}/erts-" >/dev/null 2>&1; do
      i=$((i + 1))
      if [ "$i" -gt 10 ]; then
        warn "Processes still holding $INSTALL_DIR, killing"
        pkill -9 -f "${INSTALL_DIR}/erts-" >/dev/null 2>&1 || true
        sleep 1
        break
      fi
      sleep 1
    done
  fi

  info "Creating directories"
  install -d -o "$FEATHER_USER" -g "$FEATHER_GROUP" -m 0750 "$INSTALL_DIR"
  install -d -o "$FEATHER_USER" -g "$FEATHER_GROUP" -m 0750 "$FEATHER_CONF"
  install -d -o "$FEATHER_USER" -g "$FEATHER_GROUP" -m 0750 "$FEATHER_LOG"

  info "Copying release to $INSTALL_DIR"
  # Unlink the previous release's payload before copying. Overwriting a binary
  # that is still mapped by a running process fails, but unlinking it always
  # succeeds and the copy then creates a fresh file -- so a straggling process
  # can no longer break the install. Config and logs live outside INSTALL_DIR.
  rm -rf "${INSTALL_DIR:?}/erts-"* "${INSTALL_DIR:?}/lib" "${INSTALL_DIR:?}/releases"
  cp -r "${SCRIPT_DIR}/." "$INSTALL_DIR/"
  chown -R "$FEATHER_USER":"$FEATHER_GROUP" "$INSTALL_DIR"

  if [ -d "${SCRIPT_DIR}/examples" ] && [ ! -f "${FEATHER_CONF}/server.exs" ]; then
    info "Installing example config to $FEATHER_CONF"
    cp "${SCRIPT_DIR}/examples/server.exs" "$FEATHER_CONF/server.exs"
    cp "${SCRIPT_DIR}/examples/pipeline.exs" "$FEATHER_CONF/pipeline.exs"
    chown -R "$FEATHER_USER":"$FEATHER_GROUP" "$FEATHER_CONF"
  elif [ -f "${FEATHER_CONF}/server.exs" ]; then
    warn "Config already exists in $FEATHER_CONF, skipping"
  fi

  install_service

  ok "Feather installed to $INSTALL_DIR"
  echo ""
  echo "  Config:  $FEATHER_CONF"
  echo "  Logs:    $FEATHER_LOG"
  echo ""
  echo "Next steps:"
  echo "  1. Edit $FEATHER_CONF/server.exs and pipeline.exs"
  case "$UNAME" in
    FreeBSD)
      echo "  2. sysrc feather_enable=YES"
      echo "  3. service feather start"
      ;;
    *)
      echo "  2. systemctl enable feather"
      echo "  3. systemctl start feather"
      ;;
  esac
}

# ── Uninstall ───────────────────────────────────────────

do_remove() {
  need_root

  remove_service

  info "Removing $INSTALL_DIR"
  rm -rf "$INSTALL_DIR"

  ok "Feather uninstalled"
  warn "Config ($FEATHER_CONF) and logs ($FEATHER_LOG) preserved. Remove manually if needed."
}

# ── Main ────────────────────────────────────────────────

case "${1:-install}" in
  install)  do_install ;;
  remove)   do_remove  ;;
  *)        echo "Usage: $0 [install|remove]"; exit 1 ;;
esac
