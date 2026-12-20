#!/bin/sh
# Run once from a trusted checkout on a maintainer's computer, never in CI.
set -eu
umask 077
repo=chackl1990/openwrt-dynamic-ipsets
keydir="$HOME/.config/openwrt-dynamic-ipsets"
key="$keydir/apk-signing.pem"
for cmd in gh openssl; do command -v "$cmd" >/dev/null; done
[ "$(gh api "repos/$repo" --jq .permissions.admin)" = true ] || {
    echo 'Sign in with gh as a repository administrator.' >&2
    exit 1
}
names=$(gh api --paginate "repos/$repo/actions/secrets" --jq '.secrets[].name')
if ! printf '%s\n' "$names" | grep -Fxq APK_PRIVATE_KEY; then
    if [ ! -s "$key" ]; then
        mkdir -p "$keydir"
        mkdir "$keydir/new-key"
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$keydir/new-key/key.pem"
        mv "$keydir/new-key/key.pem" "$key"
        rmdir "$keydir/new-key"
    fi
    openssl pkey -in "$key" -check -noout
    gh secret set APK_PRIVATE_KEY -R "$repo" < "$key"
    echo "Keep a secure offline backup of $key"
    openssl pkey -in "$key" -pubout | openssl dgst -sha256
else
    echo 'Keeping the existing APK_PRIVATE_KEY secret.'
fi
if [ "$(gh api "repos/$repo" --jq .has_pages)" = false ]; then
    gh api -X POST "repos/$repo/pages" -f build_type=workflow --silent
fi
[ "$(gh api "repos/$repo/pages" --jq .build_type)" = workflow ] || {
    echo 'Select GitHub Actions under Settings > Pages > Source and rerun.' >&2
    exit 1
}
gh workflow run feed.yml -R "$repo" --ref main
echo "Check deployment at https://github.com/$repo/actions/workflows/feed.yml"
