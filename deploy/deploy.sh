#!/usr/bin/env bash
# pocketid-mcp – Auto-Deploy auf dem mt-server (nach dem Muster von Blatt, ohne ntfy).
#
# Cron (elias) alle 2 Minuten:
#   */2 * * * * /DATA/AppData/pocketid-mcp/deploy.sh >/dev/null 2>>/DATA/AppData/pocketid-mcp/deploy.err
#
# Zieht ghcr.io/eliasmet/pocketid-mcp:latest. Ist das Image neu, wird der laufende
# Stand zu :previous, der neue zu :deployed, und der Container wird getauscht.
# Vorher sichert der laufende Container seine SQLite nach data/backups/.
# Wird der neue Container nicht in HEALTH_WAIT gesund, geht es zurück auf
# :previous und das Image wird gesperrt (.failed).
#
#   ./deploy.sh                wie Cron
#   ./deploy.sh --retry        gesperrte Images wieder zulassen
#   ./deploy.sh --rollback     sofort zurück auf :previous (aktuelles Image wird gesperrt)
#   ./deploy.sh --image <ref>  dieses lokale Image ausrollen (zum Testen)
# Log: deploy.log
set -euo pipefail
umask 077

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
cd "$DIR"
exec 9>"$DIR/.deploy.lock"
flock -n 9 || exit 0

REPO=ghcr.io/eliasmet/pocketid-mcp
LATEST=$REPO:latest
DEPLOYED=$REPO:deployed
PREVIOUS=$REPO:previous
CONTAINER=pocketid-mcp
HEALTH_WAIT=90

MODE=cron IMAGE=""
case "${1:-}" in
--retry) rm -f .failed; echo "gesperrte Images zurückgesetzt" ;;
--rollback) MODE=rollback ;;
--image) IMAGE="${2:?--image braucht ein Image}" MODE=image ;;
"") ;;
*) echo "unbekannte Option $1" >&2; exit 2 ;;
esac

log() { printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$DIR/deploy.log"; }
if [[ -f deploy.log && $(stat -c %s deploy.log) -gt 5000000 ]]; then
	mv -f deploy.log deploy.log.1
fi

image_id() { docker image inspect -f '{{.Id}}' "$1" 2>/dev/null || true; }
describe() {
	docker image inspect -f '{{printf "%.7s" (index .Config.Labels "org.opencontainers.image.revision")}}' "$1" 2>/dev/null || echo "?"
}
ensure_up() {
	local out
	out=$(docker compose up -d 2>&1) || log "compose up fehlgeschlagen: $out"
}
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
	docker compose up -d >>"$DIR/deploy.log" 2>&1 || true
}
backup_before_switch() {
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
' >>"$DIR/deploy.log" 2>&1
}

cur=$(image_id "$DEPLOYED")
if [[ -z $cur ]]; then
	log "kein $DEPLOYED vorhanden – einmal manuell: docker pull $LATEST && docker tag $LATEST $DEPLOYED"
	exit 1
fi

if [[ $MODE == rollback ]]; then
	prev=$(image_id "$PREVIOUS")
	[[ -n $prev && $prev != "$cur" ]] || { echo "kein anderes :previous vorhanden" >&2; exit 1; }
	echo "$cur" >>.failed
	log "manueller Rollback $(describe "$DEPLOYED") -> $(describe "$PREVIOUS")"
	switch_to "$PREVIOUS"
	wait_healthy && log "läuft wieder: $(describe "$DEPLOYED")" || log "auch :previous wird nicht gesund!"
	exit 0
fi

if [[ $MODE == image ]]; then
	target=$IMAGE
else
	if ! docker pull -q "$LATEST" >/dev/null 2>"$DIR/.pull.err"; then
		[[ -f .pull-failed ]] || { log "pull fehlgeschlagen: $(tail -1 "$DIR/.pull.err")"; touch .pull-failed; }
		ensure_up
		exit 0
	fi
	[[ -f .pull-failed ]] && { log "pull geht wieder"; rm -f .pull-failed; }
	target=$LATEST
fi
new=$(image_id "$target")
[[ -n $new ]] || { log "Image $target nicht gefunden"; exit 1; }

if [[ $new == "$cur" ]]; then
	ensure_up
	exit 0
fi
if [[ $MODE != image ]] && grep -qx "$new" .failed 2>/dev/null; then
	ensure_up
	exit 0
fi

from=$(describe "$DEPLOYED") to=$(describe "$target")
if ! backup_before_switch; then
	log "Sicherung vor dem Update fehlgeschlagen – $to wird nicht ausgerollt"
	ensure_up
	exit 1
fi
log "tausche $from -> $to"
docker tag "$DEPLOYED" "$PREVIOUS"
switch_to "$target"
if wait_healthy; then
	log "läuft: $to"
	docker images "$REPO" --filter dangling=true -q | xargs -r docker rmi >/dev/null 2>&1 || true
	exit 0
fi

log "$to wird nicht gesund – Rücksprung auf $from"
docker logs --tail 30 "$CONTAINER" >>"$DIR/deploy.log" 2>&1 || true
echo "$new" >>.failed
switch_to "$PREVIOUS"
wait_healthy && log "läuft wieder: $from" || log "auch $from wird nicht gesund!"
exit 1
