#!/usr/bin/env bash
# Smoke test on a disposable internal Docker bridge. No host ports or VPN.
set -euo pipefail
image=${1:?Pass the locally built image tag}
work=$(mktemp -d)
network=
container=
cleanup() {
    if [[ -n $container ]]; then docker rm -f -v "$container" >/dev/null; fi
    if [[ -n $network ]]; then docker network rm "$network" >/dev/null; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
network=$(docker network create --internal "bc-smoke-${work##*.}")
container=$(docker run -d --network "$network" --read-only --user 65532:65532 \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true \
    "$image" --home-lan=auto)
check_console() {
    local ip fingerprint session
    ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$container")
    for ((i=0; i<30; i++)); do
        if docker cp "$container:/var/lib/blind-compass/console-cert.pem" "$work/console.pem" 2>/dev/null &&
           session=$(curl -q --noproxy '*' --cacert "$work/console.pem" --max-time 2 -fsS \
              "https://$ip:8053/api/v1/auth/session" 2>/dev/null) &&
           grep -Eq '"setup_required"[[:space:]]*:[[:space:]]*true' <<< "$session"; then
            fingerprint=$(openssl x509 -in "$work/console.pem" -noout -fingerprint -sha256)
            docker logs "$container" > "$work/log" 2>&1
            grep -Fq "https://$ip:8053" "$work/log" || return 1
            grep -Fiq "${fingerprint#*=}" "$work/log" || return 1
            docker exec "$container" blind-compassctl setup-token > "$work/token"
            test -s "$work/token"
            if grep -Fqf "$work/token" "$work/log"; then
                echo 'Unexpected setup token in container logs' >&2
                return 1
            fi
            return 0
        fi
        sleep 1
    done
    echo 'No verified LAN console on the temporary Docker network' >&2
    return 1
}
check_console
cp "$work/console.pem" "$work/original.pem"
docker restart "$container" >/dev/null
check_console
cmp "$work/original.pem" "$work/console.pem"
echo 'Verified the LAN console, setup state, fingerprint and certificate persistence.'
