#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

build=false
pull=missing
case ${1:-} in
    --help|-h)
        printf '%s\n' 'Usage: ./install.sh [--build | --local]' \
            'Runs preflight, starts the Compose service and waits for its LAN HTTPS console.' \
            'Use --build to build from this folder before starting (recommended for the alpha).' \
            'Use --local to start an existing image without pulling.' \
            'Without flags, Compose pulls the configured image if missing.'
        exit 0
        ;;
    --build) build=true; pull=never; shift ;;
    --local) pull=never; shift ;;
esac
if (( $# )); then
    printf 'Usage: ./install.sh [--build | --local]\n' >&2
    exit 2
fi

for command in curl openssl grep sed tr mktemp; do
    if ! command -v "$command" >/dev/null; then
        printf 'Install %s and run the installer again.\n' "$command" >&2
        exit 1
    fi
done
./scripts/preflight.sh
if [[ $build == true ]]; then
    printf '%s\n' 'Building IKELOS Blind Compass. The first build downloads dependencies and may take several minutes.'
    docker compose build blind-compass
fi
docker compose up -d --no-build --pull "$pull" blind-compass
printf '%s\n' 'Waiting for the Blind Compass LAN HTTPS console.'

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cert=$scratch/console.pem

read_console_log() {
    local logs
    # Read only this container's current start. Never print raw logs in the installer.
    logs=$(timeout 3 docker logs --since "$started" --tail 200 "$container" 2>&1) || return 1
    url=$(grep -oE 'https://([0-9]{1,3}\.){3}[0-9]{1,3}:8053([^0-9]|$)' <<< "$logs" |
        sed -E 's/^(.*:8053).*/\1/' | tail -n 1)
    fingerprint=$(grep -Ei 'fingerprint|sha.?256' <<< "$logs" |
        grep -oEi '(^|[^0-9a-f:])(([0-9a-f]{2}:){31}[0-9a-f]{2}|[0-9a-f]{64})([^0-9a-f:]|$)' |
        tr -cd '[:xdigit:]\n' | tr '[:lower:]' '[:upper:]' | tail -n 1)
    [[ -n $url && ${#fingerprint} == 64 ]]
}

read_session() {
    local peer_fingerprint address=${url#https://}
    timeout 3 openssl s_client -connect "$address" </dev/null 2>/dev/null |
        openssl x509 -out "$cert" 2>/dev/null || return 1
    peer_fingerprint=$(openssl x509 -in "$cert" -noout -fingerprint -sha256) || return 1
    peer_fingerprint=${peer_fingerprint#*=}
    [[ ${peer_fingerprint//:/} == "$fingerprint" ]] || return 1
    session=$(curl -q --fail --silent --max-time 3 --noproxy '*' \
        --cacert "$cert" --capath "$scratch" "$url/api/v1/auth/session") || return 1
    grep -Eq '"setup_required"[[:space:]]*:[[:space:]]*(true|false)' <<< "$session"
}

ready=false
deadline=$((SECONDS + 60))
while (( SECONDS < deadline )); do
    if container=$(timeout 3 docker compose ps --status running --quiet blind-compass) &&
        [[ -n $container ]] &&
        started=$(timeout 3 docker inspect --format '{{.State.StartedAt}}' "$container") &&
        read_console_log && read_session &&
        [[ $(timeout 3 docker inspect --format '{{.State.Running}} {{.State.StartedAt}}' "$container") == "true $started" ]]; then
        ready=true
        break
    fi
    sleep 1
done
if [[ $ready != true ]]; then
    printf '%s\n' 'The LAN HTTPS console did not become ready. Check docker compose logs blind-compass for startup, address, port or storage errors.' >&2
    exit 1
fi

printf 'Blind Compass console: %s\nCertificate SHA-256 fingerprint: %s\n' \
    "$url" "$(sed -E 's/(..)/\1:/g; s/:$//' <<< "$fingerprint")"
printf '%s\n' 'Compare the fingerprint with the browser certificate before entering anything. Stop if it differs.'
if grep -Eq '"setup_required"[[:space:]]*:[[:space:]]*true' <<< "$session"; then
    if [[ -t 0 && -t 1 ]]; then
        if token=$(timeout 3 docker exec "$container" blind-compassctl setup-token 2>/dev/null) && [[ -n $token ]]; then
            printf 'One-time setup token: %s\n' "$token"
        else
            printf '%s\n' 'Could not retrieve the setup token. If setup is still required, run the token command in a local terminal.' >&2
            printf '%s\n' 'docker compose exec blind-compass blind-compassctl setup-token' >&2
            exit 1
        fi
    else
        printf '%s\n' 'Retrieve the one-time setup token in a local terminal:' \
            'docker compose exec blind-compass blind-compassctl setup-token'
    fi
fi
