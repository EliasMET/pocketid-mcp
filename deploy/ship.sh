#!/usr/bin/env bash
# Vom MacBook aus: Tests, Image auf dem mt-server bauen, dort ausrollen.
#
#   deploy/ship.sh            Stand von HEAD bauen und mit deploy.sh tauschen
#   deploy/ship.sh --build    nur bauen (pocketid-mcp:candidate), nicht tauschen
#   deploy/ship.sh --first    bauen und erster Start
#
# Baut nur eingecheckten Code (git archive HEAD), lokale Änderungen zählen nicht.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

HOST=${SHIP_HOST:-mt-server}
DIR=/DATA/AppData/pocketid-mcp
REV=$(git rev-parse HEAD)

[[ -z $(git status --porcelain --untracked-files=no) ]] || echo "Hinweis: lokale Änderungen werden NICHT mitgebaut (nur HEAD ${REV:0:7})."

echo "Tests …"
.venv/bin/python -m pytest -q

echo "Baue ${REV:0:7} auf $HOST …"
git archive --format=tar HEAD | ssh "$HOST" "docker build -q --pull \
	--label org.opencontainers.image.revision=$REV \
	--label org.opencontainers.image.source=https://github.com/EliasMET/pocketid-mcp \
	-t pocketid-mcp:candidate -"

case "${1:-}" in
--build) echo "gebaut: pocketid-mcp:candidate" ;;
--first) ssh "$HOST" "$DIR/deploy.sh --first" ;;
*) ssh "$HOST" "$DIR/deploy.sh" ;;
esac
