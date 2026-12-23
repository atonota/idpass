#!/usr/bin/env bash
# Compiles the idpass-session-reset Keycloak SPI provider offline against the server's jars.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: build.sh <keycloak-jars-dir> <output-dir>" >&2
  exit 2
fi

jars="$1"
out="$2"
src="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

mkdir -p -- "$work/classes/META-INF/services" "$out"
javac --release 21 -cp "$jars/*" -d "$work/classes" \
  "$src/com/atonota/idpass/SessionResetEventListenerProvider.java" \
  "$src/com/atonota/idpass/SessionResetEventListenerProviderFactory.java"
cp -- "$src/META-INF/services/org.keycloak.events.EventListenerProviderFactory" \
  "$work/classes/META-INF/services/org.keycloak.events.EventListenerProviderFactory"
jar cf "$out/idpass-session-reset.jar" -C "$work/classes" .
