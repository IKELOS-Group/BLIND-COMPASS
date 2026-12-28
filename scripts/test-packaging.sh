#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export TEST_COMMANDS="$scratch/commands"
export TEST_FINGERPRINT=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF
export TEST_TOKEN=synthetic-setup-token

# Compose can render offline. Use an explicit env file to avoid reading a user's .env.
env -u BLIND_COMPASS_IMAGE -u BLIND_COMPASS_BUILD_VERSION -u BLIND_COMPASS_LAN_IP \
    docker compose --env-file /dev/null config --format json > "$scratch/compose.json"
BLIND_COMPASS_LAN_IP=192.0.2.50 BLIND_COMPASS_IMAGE=blind-compass:local BLIND_COMPASS_BUILD_VERSION=local \
    docker compose --env-file /dev/null config --format json > "$scratch/local.json"
python3 - "$scratch/compose.json" "$scratch/local.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as file:
    config = json.load(file)
assert list(config["services"]) == ["blind-compass"]
service = config["services"]["blind-compass"]
assert service["image"] == "ghcr.io/ikelos-group/blind-compass:0.1.0-alpha.1"
assert service["command"] == ["--home-lan=auto"]
assert service["network_mode"] == "host"
assert service["user"] == "65532:65532"
assert service["read_only"] is True
assert service["cap_drop"] == ["ALL"]
assert service["cap_add"] == ["NET_BIND_SERVICE"]
assert service["security_opt"] == ["no-new-privileges:true"]
assert not any(service.get(key) for key in ("devices", "privileged", "ports", "tmpfs"))
volume, = service["volumes"]
assert volume["type"] == "volume"
assert volume["source"] in config["volumes"]
assert volume["target"] == "/var/lib/blind-compass"
assert not volume.get("read_only")

with open(sys.argv[2]) as file:
    local = json.load(file)["services"]["blind-compass"]
assert local["image"] == "blind-compass:local"
assert local["command"] == ["--home-lan=192.0.2.50"]
assert local["build"]["args"]["VERSION"] == "local"
PY

[[ $(./scripts/release-version.sh v1.2.3) == 1.2.3 ]]
[[ $(./scripts/release-version.sh v0.1.0-alpha.1) == 0.1.0-alpha.1 ]]
for invalid in v01.2.3 v1.2.3-01 v1.2.3+build latest v1.2.3-alpha..1 v1.2.3-; do
    if ./scripts/release-version.sh "$invalid" > "$scratch/version" 2>/dev/null; then
        printf 'Accepted invalid tag %s\n' "$invalid" >&2
        exit 1
    fi
done

mkdir "$scratch/bin"
cat > "$scratch/bin/stub" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail

case ${0##*/} in
    docker)
        printf '%s\n' "$*" >> "$TEST_COMMANDS"
        case "$*" in
            'compose version --short') echo v2.26.1 ;;
            'context inspect --format {{.Endpoints.docker.Host}}') echo unix:///var/run/docker.sock ;;
            'info --format '*) echo '26.1.0|linux|x86_64|/|Linux' ;;
            'compose config') echo "      - --home-lan=${TEST_LAN_IP:-auto}" ;;
            'compose config --quiet') ;;
            'compose ps --status running --quiet blind-compass')
                if [[ -n ${TEST_STARTED:-} || -s "$TEST_COMMANDS.started" ]]; then echo fixture-container; fi ;;
            'compose build blind-compass')
                if [[ ${TEST_BUILD_FAIL:-0} == 1 ]]; then exit 1; fi ;;
            'compose up -d --no-build --pull '*)
                [[ ${TEST_UP_FAIL:-0} == 0 ]] || exit 1
                echo started > "$TEST_COMMANDS.started" ;;
            'inspect --format {{.State.StartedAt}} fixture-container') echo '2026-01-01T00:00:00Z' ;;
            'inspect --format {{.State.Running}} {{.State.StartedAt}} fixture-container') echo 'true 2026-01-01T00:00:00Z' ;;
            'logs --since 2026-01-01T00:00:00Z --tail 200 fixture-container')
                printf 'msg="LAN console ready" url=https://192.0.2.50:8053 cert_sha256=%s\n' "$TEST_FINGERPRINT" ;;
            'exec fixture-container blind-compassctl setup-token') echo "$TEST_TOKEN" ;;
            *) exit 2 ;;
        esac ;;
    ip) echo '2: eth0 inet 192.0.2.50/24 scope global eth0' ;;
    ss)
        if [[ ${TEST_PORT_BUSY:-0} == 1 && "$*" == *8053* ]]; then
            echo 'LISTEN 0 10 192.0.2.50:8053 0.0.0.0:*'
        fi ;;
    openssl)
        case $1 in
            s_client) echo fixture-certificate ;;
            x509)
                if [[ $* == *-fingerprint* ]]; then
                    printf 'sha256 Fingerprint=%s\n' "${TEST_PEER_FINGERPRINT:-$TEST_FINGERPRINT}"
                else
                    cat > "$3"
                fi ;;
            *) exit 2 ;;
        esac ;;
    curl)
        [[ "$*" == *'--cacert '* && "$*" == *'https://192.0.2.50:8053/api/v1/auth/session' ]]
        printf '%s\n' session >> "$TEST_COMMANDS"
        printf '{"authenticated":false,"setup_required":%s}\n' "${TEST_SETUP_REQUIRED:-true}" ;;
esac
STUB
chmod +x "$scratch/bin/stub"
for tool in docker ip ss openssl curl; do
    ln -s stub "$scratch/bin/$tool"
done
export PATH="$scratch/bin:$PATH"
unset DOCKER_HOST DOCKER_CONTEXT

assert_absent() {
    local status=0
    grep "$@" || status=$?
    if [[ $status != 1 ]]; then
        printf 'Unexpected match or read error for %s\n' "$*" >&2
        exit 1
    fi
}

./scripts/preflight.sh > "$scratch/output"
assert_absent -Eq '^compose up |^exec ' "$TEST_COMMANDS"
if TEST_PORT_BUSY=1 TEST_LAN_IP=192.0.2.50 ./scripts/preflight.sh > "$scratch/output" 2>&1; then
    printf 'Preflight accepted an occupied console address.\n' >&2
    exit 1
fi
grep -q 'TCP 8053 is already in use' "$scratch/output"

./install.sh > "$scratch/output"
grep -q 'compose up -d --no-build --pull missing blind-compass' "$TEST_COMMANDS"
grep -q 'https://192.0.2.50:8053' "$scratch/output"
grep -q '00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF' "$scratch/output"
grep -q 'docker compose exec blind-compass blind-compassctl setup-token' "$scratch/output"
assert_absent -Fq "$TEST_TOKEN" "$scratch/output"
assert_absent -q '^exec ' "$TEST_COMMANDS"

: > "$TEST_COMMANDS"
./install.sh --build > "$scratch/output"
[[ $(grep -E '^compose (build|up) ' "$TEST_COMMANDS") == $'compose build blind-compass\ncompose up -d --no-build --pull never blind-compass' ]]
assert_absent -Fq "$TEST_TOKEN" "$scratch/output"

: > "$TEST_COMMANDS"
if TEST_BUILD_FAIL=1 ./install.sh --build > "$scratch/output" 2>&1; then
    echo 'Installer ignored a failed build.' >&2
    exit 1
fi
grep -q '^compose build blind-compass' "$TEST_COMMANDS"
assert_absent -Eq '^(compose up |session|exec )' "$TEST_COMMANDS"

: > "$TEST_COMMANDS"
if TEST_LAN_IP=192.0.2.51 ./install.sh --build > "$scratch/output" 2>&1; then
    echo 'Installer ignored a failed preflight.' >&2
    exit 1
fi
assert_absent -Eq '^compose (build|up) ' "$TEST_COMMANDS"

: > "$TEST_COMMANDS"
script -qec './install.sh --local' /dev/null </dev/null > "$scratch/output"
assert_absent -q '^compose build ' "$TEST_COMMANDS"
grep -q 'compose up -d --no-build --pull never blind-compass' "$TEST_COMMANDS"
grep -Fq "$TEST_TOKEN" "$scratch/output"
[[ $(grep -E '^(session|exec )' "$TEST_COMMANDS") == $'session\nexec fixture-container blind-compassctl setup-token' ]]

: > "$TEST_COMMANDS"
TEST_SETUP_REQUIRED=false script -qec './install.sh --local' /dev/null </dev/null > "$scratch/output"
assert_absent -Fq "$TEST_TOKEN" "$scratch/output"
assert_absent -q '^exec ' "$TEST_COMMANDS"

: > "$TEST_COMMANDS"
if TEST_UP_FAIL=1 script -qec './install.sh --local' /dev/null </dev/null > "$scratch/output"; then
    printf 'Installer succeeded with a failed Compose start.\n' >&2
    exit 1
fi
assert_absent -Eq '^(session|exec )' "$TEST_COMMANDS"
assert_absent -Fq "$TEST_TOKEN" "$scratch/output"

: > "$TEST_COMMANDS"
status=0
TEST_PEER_FINGERPRINT=bad timeout 2 script -qec './install.sh --local' /dev/null </dev/null > "$scratch/output" 2>&1 || status=$?
[[ $status == 124 ]]
grep -q '^logs ' "$TEST_COMMANDS"
assert_absent -Eq '^(session|exec )' "$TEST_COMMANDS"
assert_absent -Fq "$TEST_TOKEN" "$scratch/output"
printf '%s\n' 'Packaging tests passed.'
