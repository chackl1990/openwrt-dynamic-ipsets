#!/bin/sh
# Usage: feed.sh RELEASE_DIR NEW_PAGES_DIR PRIVATE_KEY
set -eu
src=$(cd "$1" && pwd)
mkdir "$2"
site=$(cd "$2" && pwd)
key=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
repo="$site/25.12"
mkdir "$repo" "$work/keys" "$work/fetched" "$work/empty"
openssl pkey -in "$key" -pubout -out "$work/keys/dynamic-ipsets.pem"
cp "$work/keys/dynamic-ipsets.pem" "$site/"
touch "$site/.nojekyll"

# Check the original release files before adding signatures to separate copies.
(
    cd "$src"
    set -- dynamic-ipsets-*.apk luci-app-dynamic-ipsets-*.apk
    [ "$#" -eq 2 ] && [ "$2" = "luci-app-$1" ] || exit 1
    printf '%s\n' "$1" | grep -Eq '^dynamic-ipsets-[0-9][0-9A-Za-z._+-]*\.apk$'
    sha256sum "$@" > "$work/computed"
    cmp SHA256SUMS "$work/computed"
    cp "$@" "$repo/"
)

for file in "$repo"/*.apk; do
    # adbsign needs permission to read the unsigned input. Never pass this
    # flag to a client, index creation, signature check or installation.
    apk adbsign --allow-untrusted --sign-key "$key" "$file"
done
trusted() { apk --keys-dir "$work/keys" "$@"; }
trusted mkndx --sign-key "$key" -o "$repo/packages.adb" "$repo"/*.apk
trusted verify "$repo/packages.adb" "$repo"/*.apk
if apk --keys-dir "$work/empty" verify "$repo/packages.adb" >/dev/null 2>&1; then
    echo 'Index unexpectedly trusted without its public key' >&2
    exit 1
fi
trusted --repositories-file /dev/null -X "$repo/packages.adb" fetch -o "$work/fetched" dynamic-ipsets luci-app-dynamic-ipsets
for file in "$repo"/*.apk; do
    cmp "$file" "$work/fetched/${file##*/}"
done
sha256sum "$site/dynamic-ipsets.pem"
