#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

fail() { printf 'Preflight: %s\n' "$*" >&2; exit 1; }
warn() { printf 'Preflight warning: %s\n' "$*" >&2; }

printf '%s\n' 'Blind Compass requires a VPN for external DNS. Have a Mullvad account or a WireGuard client profile with provider endpoint and keys ready. Enter these in the setup wizard.'
for command in docker ip ss awk df timeout; do
    command -v "$command" >/dev/null || fail "Install $command and run preflight again."
done
[[ $(uname -s) == Linux ]] || fail 'This host-network deployment requires Linux.'
case $(uname -m) in
    x86_64|aarch64) ;;
    *) fail 'Use an AMD64 or 64-bit ARM Linux host.' ;;
esac

compose_version=$(docker compose version --short) || fail 'Install the Docker Compose v2 plugin.'
compose_version=${compose_version#v}
[[ $compose_version =~ ^2\.([0-9]+)\. ]] && (( 10#${BASH_REMATCH[1]} >= 20 )) ||
    [[ $compose_version =~ ^([3-9]|[1-9][0-9]+)\. ]] ||
    fail 'Use Docker Compose 2.20 or later.'
if [[ -z ${DOCKER_CONTEXT:-} && -n ${DOCKER_HOST:-} ]]; then
    docker_endpoint=$DOCKER_HOST
else
    docker_endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}') ||
        fail 'Could not inspect the active Docker context.'
fi
[[ $docker_endpoint == unix:///* ]] || fail 'Select a local Docker Engine context.'
engine=$(timeout 10 docker info --format '{{.ServerVersion}}|{{.OSType}}|{{.Architecture}}|{{.DockerRootDir}}|{{.OperatingSystem}}') ||
    fail 'Start Docker Engine and check that your account has access to its local socket.'
IFS='|' read -r engine_version engine_os engine_arch docker_root engine_system <<< "$engine"
[[ $engine_os == linux && $engine_system != *'Docker Desktop'* ]] ||
    fail 'Use Docker Engine directly on the Linux host.'
case $engine_arch in
    x86_64|aarch64|amd64|arm64) ;;
    *) fail 'Use an AMD64 or ARM64 Docker Engine.' ;;
esac
printf 'Docker Engine %s (%s), Compose %s\n' "$engine_version" "$engine_arch" "$compose_version"

[[ -r compose.yaml ]] || fail 'Run from a checkout containing readable Compose files.'
# Read the resolved service argument, including .env overrides, on Compose 2.20+.
settings=$(docker compose config) || fail 'Check compose.yaml and .env.'
lan_ip=$(awk '$1 == "-" && $2 ~ /^--home-lan=/ {sub(/^--home-lan=/, "", $2); print $2; exit}' <<< "$settings")
[[ -n $lan_ip ]] || fail 'Expected --home-lan in the resolved Compose command.'
addresses=$(ip -4 -o addr show up scope global | awk '{sub(/\/.*/, "", $4); print $4 " (" $2 ")"}')
[[ -n $addresses ]] || fail 'Connect the Linux host to the home LAN and assign an IPv4 address.'
printf 'Host IPv4 addresses\n%s\n' "$addresses"
if [[ $lan_ip != auto ]] && ! awk -v ip="$lan_ip" '$1 == ip {found=1} END {exit !found}' <<< "$addresses"; then
    fail 'Set BLIND_COMPASS_LAN_IP to auto or an IPv4 address assigned to an active LAN interface.'
fi

running=$(docker compose ps --status running --quiet blind-compass) || fail 'Could not inspect the Compose service.'
console_sockets=$(ss -H -ltn 'sport = :8053') || fail 'Could not inspect TCP port 8053.'
if [[ -n $console_sockets ]]; then
    if [[ -z $running ]] && [[ $lan_ip == auto ]] &&
        awk -v hosts="$addresses" '
            BEGIN {
                n=split(hosts, lines, "\n")
                for (i=1; i<=n; i++) {split(lines[i], fields, " "); local_ip[fields[1]]=1}
            }
            {addr=$4; sub(/:8053$/, "", addr); if (addr=="*" || addr=="0.0.0.0" || addr=="[::]" || addr in local_ip) conflict=1}
            END {exit !conflict}
        ' <<< "$console_sockets"; then
        warn 'TCP 8053 is in use on a LAN address. If needed, select a free LAN address with BLIND_COMPASS_LAN_IP.'
    elif [[ -z $running && $lan_ip != auto ]] &&
        awk -v ip="$lan_ip" '$4==ip ":8053" || $4=="0.0.0.0:8053" || $4=="*:8053" {found=1} END {exit !found}' <<< "$console_sockets"; then
        fail 'TCP 8053 is already in use on the selected address. Choose another LAN address or resolve the conflict before starting.'
    fi
fi
dns_sockets=$(ss -H -ltun 'sport = :53') || fail 'Could not inspect DNS port 53.'
if [[ -n $dns_sockets ]]; then
    printf 'Existing DNS listeners on TCP or UDP 53\n%s\n' "$dns_sockets"
    warn 'Review overlapping addresses before enabling LAN DNS in the wizard.'
fi

# Filesystem statistics can be readable even when Docker's contents are private.
if [[ -d $docker_root ]] && space=$(df -Pk -- "$docker_root" 2>/dev/null); then
    printf 'Docker storage (KiB)\n%s\n' "$space"
    if ! awk 'NR==2 && $4 >= 262144 {enough=1} END {exit !enough}' <<< "$space"; then
        warn 'Docker storage has less than 256 MiB free. Check space before pulling or building.'
    fi
else
    warn "Your account cannot check free space at $docker_root. Check that filesystem before installing."
fi
printf '%s\n' 'Docker manages the named data volume. The image initializes a new volume for UID and GID 65532. Startup verifies service access to the data.'
