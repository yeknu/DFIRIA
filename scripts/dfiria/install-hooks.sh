#!/usr/bin/env bash
# DFIRIA — activa el hook de pre-commit con gitleaks en este clon.
#
#   scripts/dfiria/install-hooks.sh                    # gitleaks en el PATH
#   scripts/dfiria/install-hooks.sh /ruta/a/gitleaks   # binario en otra ruta
#
# Configura core.hooksPath=.githooks y, si se pasa, dfiria.gitleaks=<ruta> (solo
# en la config local del repo). El hook falla cerrado si no encuentra gitleaks.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

MIN=8.30.1

if [ $# -ge 1 ]; then
  git config dfiria.gitleaks "$1"
fi
bin=${GITLEAKS:-$(git config --get dfiria.gitleaks || command -v gitleaks || true)}

if [ -z "$bin" ] || ! "$bin" version >/dev/null 2>&1; then
  cat >&2 <<EOF
[x] gitleaks no encontrado. Instálalo (>= $MIN) y vuelve a ejecutar este script:
    - Windows: winget install --id Gitleaks.Gitleaks
    - macOS:   brew install gitleaks
    - O descarga la release de https://github.com/gitleaks/gitleaks/releases,
      verifica su SHA-256 contra gitleaks_<versión>_checksums.txt y pasa la ruta
      como argumento a este script.
EOF
  exit 1
fi

ver=$("$bin" version | sed 's/^v//')
if [ "$(printf '%s\n%s\n' "$MIN" "$ver" | sort -V | head -1)" != "$MIN" ]; then
  echo "[x] gitleaks $ver es anterior a $MIN; actualízalo." >&2
  exit 1
fi

chmod +x .githooks/pre-commit .githooks/gitleaks-staged.sh 2>/dev/null || true
git config core.hooksPath .githooks
echo "[+] core.hooksPath=.githooks · gitleaks $ver ($bin)"
echo "    Nota: 'npm install' en web/ sin --ignore-scripts deja core.hooksPath en husky;"
echo "    web/.husky/pre-commit también ejecuta gitleaks, así que el escaneo se mantiene."
