#!/usr/bin/env bash
# DFIRIA — build y tests en contenedores, sin toolchain local.
#
# Usa las mismas imágenes fijadas por digest que el Dockerfile / docker-compose.yml:
# Postgres en una red Docker aislada (sin puertos en el host), la web en node:22
# y Go en la imagen golang del Dockerfile. La contraseña de Postgres se genera en cada ejecución y
# no se guarda en ningún fichero.
#
# Uso (desde la raíz del repo, Git Bash o Linux):
#   scripts/dfiria/test-in-docker.sh            # web + binario embedui + tests Go y web
#   SKIP_WEB=1 scripts/dfiria/test-in-docker.sh # solo Go (reutiliza server/webui/dist)
#   SKIP_WEB=1 GO_TEST_ARGS="-run Prompt ./agent" scripts/dfiria/test-in-docker.sh
#
# Los tests Go corren como root dentro del contenedor. Los tests *AsRoot del paquete
# server bajan a uid 10001 y vuelven a ejecutar el binario de test; `go test` lo deja
# en un directorio 0700, así que se ejecuta mediante -exec con un wrapper que lo copia
# a una ruta legible (como /app/artex en la imagen).
set -euo pipefail
cd "$(cd "$(dirname "$0")/../.." && pwd)"
export MSYS_NO_PATHCONV=1

NODE_IMG=$(grep -oE 'node:22-bookworm-slim@sha256:[0-9a-f]+' Dockerfile | head -1)
GO_IMG=$(grep -oE 'golang:[0-9.]+-bookworm@sha256:[0-9a-f]+' Dockerfile | head -1)
PG_IMG=$(grep -oE 'postgres:16-alpine@sha256:[0-9a-f]+' docker-compose.yml | head -1)
NET=dfiria-test
PG=dfiria-test-pg
SRC=$(pwd -W 2>/dev/null || pwd)
PW=$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')
DSN="postgres://artex:${PW}@${PG}:5432/artextest?sslmode=disable"

cleanup() { docker rm -f "$PG" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" \
  -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$PW" -e POSTGRES_DB=artextest \
  --health-cmd "pg_isready -U artex" --health-interval 2s "$PG_IMG" >/dev/null
until [ "$(docker inspect -f '{{.State.Health.Status}}' "$PG")" = healthy ]; do sleep 1; done
echo "[+] postgres listo"

if [ "${SKIP_WEB:-0}" != 1 ]; then
  docker run --rm -e NEXT_TELEMETRY_DISABLED=1 -v "$SRC:/src" -v dfiria-web-node-modules:/src/web/node_modules \
    -w /src/web "$NODE_IMG" bash -euc '
      npm ci --ignore-scripts --no-audit --no-fund
      npx biome ci .
      npx tsc --noEmit
      for t in polling replay upload traffic-stream sse auth tamper-hooks i18n navigation chat-filter bash \
               openai-compatible reducers activity-merge chat-mentions format http-href; do
        npm run -s "test:$t"
      done
      npm run build:static'
  rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -a web/out/. server/webui/dist/
  echo "[+] web: lint, tipos, tests y export OK"
fi

docker run --rm --network "$NET" -e ARTEX_PG_DSN="$DSN" -e GOFLAGS=-buildvcs=false \
  -e GO_TEST_ARGS="${GO_TEST_ARGS:-./...}" \
  -v "$SRC:/src" -v dfiria-gomod:/go/pkg/mod -v dfiria-gocache:/root/.cache/go-build \
  -w /src "$GO_IMG" bash -euc '
    files=$(gofmt -l $(git ls-files --cached --others --exclude-standard "*.go" 2>/dev/null || find . -name "*.go" -not -path "./web/*"))
    if [ -n "$files" ]; then echo "gofmt required:"; echo "$files"; exit 1; fi
    go build ./...
    go vet ./...
    go build -tags embedui -o /tmp/artex ./cmd/artex
    echo "[+] binario embedui OK ($(du -h /tmp/artex | cut -f1))"
    printf "#!/bin/sh\nd=\$(mktemp -d /opt/gotest.XXXXXX); chmod 0755 \$d; cp \"\$1\" \$d/; chmod 0755 \$d/*; b=\$d/\$(basename \"\$1\"); shift; exec \"\$b\" \"\$@\"\n" > /usr/local/bin/go-test-exec
    chmod 0755 /usr/local/bin/go-test-exec
    # shellcheck disable=SC2086 # GO_TEST_ARGS se parte en palabras a propósito
    go test -p 1 -exec /usr/local/bin/go-test-exec $GO_TEST_ARGS'
echo "[+] tests Go OK"
