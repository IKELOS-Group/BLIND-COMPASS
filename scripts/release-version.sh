#!/usr/bin/env bash
set -euo pipefail

tag=${1:-}
number='(0|[1-9][0-9]*)'
if [[ ! $tag =~ ^v$number\.$number\.$number(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] ||
    (( ${#tag} > 129 )); then
    printf '%s\n' 'Use a v-prefixed semantic version without build metadata, such as v0.1.0-alpha.1.' >&2
    exit 1
fi
version=${tag#v}
core=${version%%-*}
if [[ $version != "$core" ]]; then
    IFS=. read -ra identifiers <<< "${version#*-}"
    for identifier in "${identifiers[@]}"; do
        if [[ $identifier =~ ^0[0-9]+$ ]]; then
            printf '%s\n' 'Numeric prerelease identifiers cannot have leading zeroes.' >&2
            exit 1
        fi
    done
fi
printf '%s\n' "$version"
