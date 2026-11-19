#!/usr/bin/env bash
# pocketid-mcp – Tausch auf dem mt-server (/DATA/AppData/pocketid-mcp/deploy.sh).
#
# Das Image wird auf dem Server gebaut (deploy/ship.sh vom MacBook aus) und als
# pocketid-mcp:candidate abgelegt. Dieses Skript tauscht es ein:
#   1. laufender Container sichert seine SQLite nach data/backups/
#   2. :deployed -> :previous, :candidate -> :deployed, compose up
#   3. nicht in HEALTH_WAIT gesund -> zurück auf :previous
#
#   ./deploy.sh              :candidate ausrollen
#   ./deploy.sh --rollback   zurück auf :previous
#   ./deploy.sh --first      erster Start (kein laufender Stand)
# Log: deploy.log
set -euo pipefail
umask 077

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
cd "$DIR"
exec 9>"$DIR/.deploy.lock"
flock -n 9 || { echo "läuft schon" >&2; exit 1; }

REPO=pocketid-mcp
CANDIDATE=$REPO:candidate
DEPLOYED=$REPO:deployed
PREVIOUS=$REPO:previous
CONTAINER=pocketid-mcp
HEALTH_WAIT=90

log() { printf '%s %s\n' "$(date '+%F %T')" "$*" | tee -a "$DIR/deploy.log"; }
image_id() { docker image inspect -f '{{.Id}}' "$1" 2>/dev/null || true; }
describe() { docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1" 2>/dev/null | cut -c1-7 || echo "?"; }
wait_healthy() {
	local t=0 health status restarts
	while ((t < HEALTH_WAIT)); do
		read -r health status restarts < <(docker inspect -f '{{.State.Health.Status}} {{.State.Status}} {{.RestartCount}}' "$CONTAINER" 2>/dev/null || echo "missing missing 0")
		[[ $health == healthy ]] && return 0
		[[ $status == exited || $status == dead || $status == restarting || $restarts -gt 0 ]] && return 1
		sleep 3
		t=$((t + 3))
	done
	return 1
}
switch_to() {
	docker tag "$1" "$DEPLOYED"
	docker compose up -d >>"$DIR/deploy.log" 2>&1
}
backup() {
	[[ $(docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null) == running ]] || return 0
	[[ -f data/pocketid-mcp.sqlite3 ]] || return 0
	docker exec "$CONTAINER" python -c '
import sqlite3, time, pathlib
d = pathlib.Path("/data/backups"); d.mkdir(mode=0o700, exist_ok=True)
dst = d / time.strftime("pocketid-mcp-%Y%m%d-%H%M%S.sqlite3")
src = sqlite3.connect("/data/pocketid-mcp.sqlite3"); out = sqlite3.connect(dst)
src.backup(out); out.close(); src.close(); dst.chmod(0o600)
for old in sorted(d.glob("pocketid-mcp-*.sqlite3"))[:-10]: old.unlink()
print("Sicherung", dst.name)
' | tee -a "$DIR/deploy.log"
}

case "${1:-}" in
--rollback)
	[[ -n $(image_id "$PREVIOUS") ]] || { echo "kein :previous" >&2; exit 1; }
	log "Rollback $(describe "$DEPLOYED") -> $(describe "$PREVIOUS")"
	switch_to "$PREVIOUS"
	wait_healthy && log "läuft wieder: $(describe "$DEPLOYED")" || { log "auch :previous wird nicht gesund!"; exit 1; }
	exit 0
	;;
--first)
	[[ -n $(image_id "$CANDIDATE") ]] || { echo "kein :candidate" >&2; exit 1; }
	log "erster Start $(describe "$CANDIDATE")"
	switch_to "$CANDIDATE"
	wait_healthy && log "läuft: $(describe "$DEPLOYED")" || { log "nicht gesund"; docker logs --tail 40 "$CONTAINER"; exit 1; }
	exit 0
	;;
"") ;;
*) echo "unbekannte Option $1" >&2; exit 2 ;;
esac

new=$(image_id "$CANDIDATE") cur=$(image_id "$DEPLOYED")
[[ -n $new ]] || { echo "kein :candidate – erst ship.sh" >&2; exit 1; }
[[ -n $cur ]] || { echo "kein :deployed – erst --first" >&2; exit 1; }
[[ $new != "$cur" ]] || { log "Kandidat ist schon ausgerollt"; exit 0; }

backup || { log "Sicherung fehlgeschlagen – kein Tausch"; exit 1; }
from=$(describe "$DEPLOYED") to=$(describe "$CANDIDATE")
log "tausche $from -> $to"
docker tag "$DEPLOYED" "$PREVIOUS"
switch_to "$CANDIDATE"
if wait_healthy; then
	log "läuft: $to"
	docker image prune -f >/dev/null 2>&1 || true
	exit 0
fi
log "$to wird nicht gesund – Rücksprung auf $from"
docker logs --tail 30 "$CONTAINER" >>"$DIR/deploy.log" 2>&1 || true
switch_to "$PREVIOUS"
wait_healthy && log "läuft wieder: $from" || log "auch $from wird nicht gesund!"
exit 1
