#!/bin/sh
set -eu
cd "$(dirname "$0")"
version=${VERSION:-1.3.2-r1}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/etc" "$work/ui/www" "$work/service" dist
# Resolve the build user's IDs to root in APK metadata, also on rootless builders.
echo "root:x:$(id -u):$(id -g):root:/root:/bin/sh" > "$work/etc/passwd"
echo "root:x:$(id -g):" > "$work/etc/group"
cp -R dynamic-ipsets/* "$work/service/"
cp -R luci-app-dynamic-ipsets/root/* "$work/ui/"
cp -R luci-app-dynamic-ipsets/htdocs/* "$work/ui/www/"
chmod -R u=rwX,go=rX "$work/service" "$work/ui"
package() {
	name=$1 files=$2 deps=$3 description=$4
	shift 4
	out="$PWD/dist/$name-$version.apk"
	apk --root "$work" mkpkg --info "name:$name" --info "version:$version" \
		--info "description:$description" --info "arch:noarch" --info "depends:$deps" \
		--info "url:https://github.com/chackl1990/openwrt-dynamic-ipsets" \
		--files "$work/$files" --output "$out" "$@"
	apk adbdump "$out" > "$work/metadata"
	grep -q 'user: root' "$work/metadata"
	if grep -E '(user|group): ' "$work/metadata" | grep -v ': root$'; then exit 1; fi
}
package dynamic-ipsets service 'firewall4 usign ucode ucode-mod-fs ucode-mod-uci ucode-mod-socket' \
	'Dynamic dual-stack source address sets for firewall4' \
	--script post-install:packaging/install --script post-upgrade:packaging/install \
	--script pre-deinstall:packaging/remove
package luci-app-dynamic-ipsets ui "dynamic-ipsets=$version luci-base rpcd-mod-file" \
	'LuCI administration for Dynamic IP Sets' \
	--script pre-upgrade:packaging/luci-pre-upgrade \
	--script post-install:packaging/luci --script post-upgrade:packaging/luci \
	--script post-deinstall:packaging/luci
(cd dist && sha256sum "dynamic-ipsets-$version.apk" "luci-app-dynamic-ipsets-$version.apk" > SHA256SUMS)
