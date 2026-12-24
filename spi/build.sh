#!/usr/bin/env bash
# Compiles the idpass Keycloak providers offline against the server's jars.
# The jar holds the session reset event listener and the admin network filter.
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
  "$src/com/atonota/idpass/SessionResetEventListenerProviderFactory.java" \
  "$src/com/atonota/idpass/AdminNetworkFilter.java"
cp -- "$src/META-INF/services/org.keycloak.events.EventListenerProviderFactory" \
  "$work/classes/META-INF/services/org.keycloak.events.EventListenerProviderFactory"
# An empty beans.xml lets the Keycloak build index the admin network filter.
: > "$work/classes/META-INF/beans.xml"
jar cf "$out/idpass-session-reset.jar" -C "$work/classes" .
