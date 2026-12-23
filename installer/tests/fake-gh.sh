#!/bin/bash
# Stands in for the GitHub CLI in attested_release_tests.rs, which links it into a temporary
# directory. Hands out artifact/, answers with attestation.json, and logs every call.
set -eu
base=$(dirname "$0")
printf '%s\n' "$*" >> "$base/calls.log"
if [ "$1 $2" = "run download" ]; then
  while [ "$1" != --dir ]; do shift; done
  cp -RP "$base/artifact/." "$2/"
else
  [ ! -e "$base/reject" ] || { echo "no matching attestation" >&2; exit 1; }
  cat "$base/attestation.json"
fi
