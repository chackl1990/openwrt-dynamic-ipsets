#!/bin/sh
# Exercise the packaged hooks with recording stand-ins for OpenWrt services.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export root
unset IPKG_INSTROOT
extract_hook() {
	apk adbdump "$1" > "$root/dump"
	awk -v hook="$2:" '
		$1 == hook { active=1; next }
		active && !/^    / { exit }
		active { print substr($0, 5) }
	' "$root/dump" | sed -e "s|/etc/init.d/|$root/|g" \
		-e "s|/tmp/luci-indexcache|$root/luci-indexcache|g" \
		-e "s|/proc/[^/]*/comm|$root/comm|g" > "$root/$3"
	grep -q '^#!/bin/sh' "$root/$3"
}

for service in dynamic-ipsets rpcd uhttpd; do
	cat > "$root/$service" <<'STUB'
#!/bin/sh
name=${0##*/}
if [ "$1" = running ]; then
	test -f "$root/$name.up"
	exit $?
fi
echo "$name $1" >> "$root/log"
STUB
	chmod +x "$root/$service"
done

version=${VERSION:-$(sed -n 's/^version=.*:-\(.*\)}/\1/p' build.sh)}
for action in post-install post-upgrade; do
	export APK_SCRIPT="$action"
	extract_hook "dist/dynamic-ipsets-$version.apk" "$action" backend
	extract_hook "dist/luci-app-dynamic-ipsets-$version.apk" "$action" ui
	: > "$root/log"
	touch "$root/luci-indexcache.test" "$root/rpcd.up"
	if [ "$action" = post-install ]; then
		IPKG_INSTROOT=/image sh "$root/backend"
		IPKG_INSTROOT=/image sh "$root/ui"
		test ! -s "$root/log"
		test -f "$root/luci-indexcache.test"
		touch "$root/uhttpd.up"
	else
		touch "$root/dynamic-ipsets.up"
		rm "$root/uhttpd.up"
	fi
	sh "$root/backend"
	echo apk > "$root/comm"
	sh "$root/ui"
	test ! -e "$root/luci-indexcache.test"
	test "$(head -1 "$root/log")" = 'dynamic-ipsets enable'
	test "$(wc -l < "$root/log")" -eq 2
	echo finished > "$root/comm"
	sleep 5
	if [ "$action" = post-install ]; then
		expected='dynamic-ipsets start
rpcd restart
uhttpd restart'
	else
		expected='dynamic-ipsets restart
rpcd restart'
	fi
	cat "$root/log"
	test "$(tail -n +2 "$root/log")" = "$expected"
done
: > "$root/log"
rm "$root/dynamic-ipsets.up"
sh "$root/backend"
test "$(tail -1 "$root/log")" = 'dynamic-ipsets start'
echo 'APK install and upgrade hooks passed'
