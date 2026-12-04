#!/bin/sh
# DFIRIA — escaneo de secretos de lo que va a entrar en el commit.
#
# Lo llaman .githooks/pre-commit y web/.husky/pre-commit, para que funcione tanto
# con core.hooksPath=.githooks (scripts/dfiria/install-hooks.sh) como si husky lo
# ha reescrito al hacer `npm install` en web/.
#
# Falla cerrado: si no encuentra gitleaks, el commit no se hace.
# Binario: `git config dfiria.gitleaks <ruta>`, o la variable GITLEAKS, o gitleaks en el PATH.
set -eu

root=$(git rev-parse --show-toplevel)
bin=${GITLEAKS:-$(git config --get dfiria.gitleaks || true)}
[ -n "$bin" ] || bin=$(command -v gitleaks || true)

found=0
if [ -n "$bin" ]; then
  if [ -x "$bin" ] || command -v "$bin" >/dev/null 2>&1; then found=1; fi
fi
if [ "$found" -ne 1 ]; then
  echo "[gitleaks] no encontrado: commit bloqueado." >&2
  echo "[gitleaks] Ejecuta scripts/dfiria/install-hooks.sh para ver cómo instalarlo." >&2
  exit 1
fi

if ! "$bin" git --staged --no-banner --redact --exit-code 1 \
     --config "$root/.gitleaks.toml" "$root"; then
  echo "" >&2
  echo "[gitleaks] Posible secreto en los cambios preparados: commit bloqueado." >&2
  echo "[gitleaks] Quita el valor del fichero (credenciales, logs, evidencias y datos" >&2
  echo "[gitleaks] de cliente nunca van al repo). Si es un valor sintético de un test," >&2
  echo "[gitleaks] añade ese valor exacto a la allowlist de .gitleaks.toml en el mismo commit." >&2
  exit 1
fi
