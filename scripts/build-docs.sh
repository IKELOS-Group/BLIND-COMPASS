#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/content"
cp -R docs assets notices GLOSSARY.md CONTRIBUTING.md SECURITY.md CODE_OF_CONDUCT.md TRADEMARKS.md THIRD_PARTY_NOTICES.md LICENSE "$work/content/"
cp .env.example "$work/content/env.example.txt"
cp scripts/preflight.sh "$work/content/preflight.sh.txt"
sed -i 's|](../../../.env.example)|](../../../env.example.txt)|g; s|](../../../scripts/preflight.sh)|](../../../preflight.sh.txt)|g' "$work/content/docs/guides/install/docker-compose.md"
cp mkdocs.yml "$work/"
# Mirror the repository's paths so the same relative links work on GitHub and Pages.
cp scripts/site-home.md "$work/content/index.md"
for family in inter jetbrains-mono; do
    cp internal/server/dist/assets/"$family"-latin-wght-normal-*.woff2 "$work/content/assets/$family.woff2"
done
python3 -m mkdocs build --strict --config-file "$work/mkdocs.yml" --site-dir "$PWD/site"
