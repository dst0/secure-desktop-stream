#!/bin/sh
# Round-trip test for pbsnap on a private named pasteboard (the general pasteboard is not touched).
# macOS only. Usage: tools/e2e/pbsnap/test-pbsnap.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
swiftc -O -o "$tmp/pbsnap" "$here/pbsnap.swift"
swiftc -O -o "$tmp/pbfixture" "$here/pbfixture.swift"
name="sds-e2e-pbsnap-test-$$"
export PBSNAP_PASTEBOARD="$name"

"$tmp/pbfixture" fill "$name"                   # two items: text+HTML, and a custom binary type
"$tmp/pbsnap" save "$tmp/a.plist" >/dev/null
mode=$(stat -f %Lp "$tmp/a.plist")
[ "$mode" = 600 ] || { echo "FAIL: snapshot mode $mode, want 600"; exit 1; }
"$tmp/pbfixture" clobber "$name"                # replace everything with one unrelated item
"$tmp/pbsnap" restore "$tmp/a.plist" >/dev/null
"$tmp/pbsnap" save "$tmp/b.plist" >/dev/null
cmp -s "$tmp/a.plist" "$tmp/b.plist" || { echo "FAIL: restored pasteboard differs from the snapshot"; exit 1; }
"$tmp/pbfixture" check "$name"                  # the fixture's own view of the restored items

"$tmp/pbfixture" empty "$name"
"$tmp/pbsnap" save "$tmp/e.plist" >/dev/null
"$tmp/pbfixture" fill "$name"
"$tmp/pbsnap" restore "$tmp/e.plist" >/dev/null
"$tmp/pbfixture" isempty "$name"

if "$tmp/pbsnap" bogus "$tmp/x" 2>/dev/null; then echo "FAIL: bad subcommand accepted"; exit 1; fi
"$tmp/pbfixture" release "$name"
echo "pbsnap: all checks passed"
